package cmd

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

// AuthPFStatus represents the status response from the API
type AuthPFStatus struct {
	Username  string    `json:"username"`
	UserIP    string    `json:"user_ip"`
	UserID    int       `json:"user_id"`
	Timeout   string    `json:"timeout,omitempty"`
	ExpiresAt time.Time `json:"expire_at"`
}

// AuthPFAnchorsResponse represents the API response with anchor and server time
type AuthPFAnchorsResponse struct {
	Anchors    map[string]*AuthPFStatus `json:"anchors"`
	ServerTime time.Time                `json:"server_time"`
}

// sanitize strips terminal control characters from everything in this response that the
// server chose, the anchor fields and the anchor keys alike. This runs at the boundary
// where server data becomes program data, so no renderer has to remember it; a new string
// field on AuthPFStatus has to be added here.
func (r *AuthPFAnchorsResponse) sanitize() {
	if r.Anchors == nil {
		return
	}
	anchors := make(map[string]*AuthPFStatus, len(r.Anchors))
	for key, status := range r.Anchors {
		if status != nil {
			status.Username = sanitizeDisplay(status.Username)
			status.UserIP = sanitizeDisplay(status.UserIP)
			status.Timeout = sanitizeDisplay(status.Timeout)
		}
		anchors[sanitizeDisplay(key)] = status
	}
	r.Anchors = anchors
}

var authpfCmd = &cobra.Command{
	Use:   "authpf",
	Short: "Manage authpf anchors [client only]",
	Long:  "Activate, deactivate, and check status of authpf anchors",
}

var authpfActivateCmd = &cobra.Command{
	Use:           "activate",
	Short:         "Activate authpf anchor",
	Long:          "Activate an authpf anchor for a user",
	SilenceUsage:  true,
	SilenceErrors: true,
	RunE: func(cmd *cobra.Command, args []string) error {
		if viper.GetString(VIPER_PARAM_SERVER) == "" {
			return fmt.Errorf("not authenticated. Please login first")
		}

		// A stored credentials file is enough to log in here, that is what it is for.
		if viper.GetString(VIPER_PARAM_AUTHPF_TOKEN) == "" {
			if err := loginWithStoredCredentials(); err != nil {
				return fmt.Errorf("no token stored and automatic login failed: %w", err)
			}
			fmt.Println(mark("✅ ") + "Logged in from stored credentials")
		}

		copyFlagToViper(cmd, "username", VIPER_PARAM_AUTHPF_USERNAME)
		copyFlagToViper(cmd, "timeout", VIPER_PARAM_AUTHPF_TIMEOUT)

		if viper.GetString(VIPER_PARAM_AUTHPF_USERNAME) == "" {
			viper.Set(VIPER_PARAM_AUTHPF_USERNAME, viper.GetString(VIPER_PARAM_USERNAME))
		}

		// Call activate endpoint
		if err := activateAuthPFAnchor(); err != nil {
			return fmt.Errorf("%v", err)
		}

		fmt.Println(mark("✅ ") + "AuthPF anchor activated successfully")
		return nil
	},
}

var authpfDeactivateCmd = &cobra.Command{
	Use:           "deactivate",
	Short:         "Deactivate authpf anchor",
	Long:          "Deactivate an authpf anchor for a user",
	SilenceUsage:  true,
	SilenceErrors: true,
	RunE: func(cmd *cobra.Command, args []string) error {
		if viper.GetString(VIPER_PARAM_SERVER) == "" || viper.GetString(VIPER_PARAM_AUTHPF_TOKEN) == "" {
			return fmt.Errorf("not authenticated. Please login first")
		}

		copyFlagToViper(cmd, "username", VIPER_PARAM_AUTHPF_USERNAME)
		all, _ := cmd.Flags().GetBool("all")

		// Call deactivate endpoint
		if err := deactivateAuthPFAnchor(all); err != nil {
			return fmt.Errorf("%v", err)
		}

		fmt.Println(mark("✅ ") + "AuthPF anchor deactivated successfully")
		return nil
	},
}

var authpfStatusCmd = &cobra.Command{
	Use:           "status",
	Short:         "Check authpf anchor status",
	Long:          "Check the status of an authpf anchor",
	SilenceUsage:  true,
	SilenceErrors: true,
	RunE: func(cmd *cobra.Command, args []string) error {

		if viper.GetString(VIPER_PARAM_SERVER) == "" || viper.GetString(VIPER_PARAM_AUTHPF_TOKEN) == "" {
			return fmt.Errorf("not authenticated. Please login first")
		}

		validation, err := validateTokenAgainstServer()
		if err != nil {
			return fmt.Errorf("token validation: %w", err)
		}
		if !validation.valid {
			return errors.New("token rejected by server, please run auth login")
		}

		copyFlagToViper(cmd, "username", VIPER_PARAM_AUTHPF_USERNAME)
		all, _ := cmd.Flags().GetBool("all")

		// Use provided username or fall back to authenticated user
		if viper.GetString(VIPER_PARAM_AUTHPF_USERNAME) == "" {
			viper.Set(VIPER_PARAM_AUTHPF_USERNAME, viper.GetString(VIPER_PARAM_USERNAME))
		}

		// Call status endpoint
		statusData, err := getAuthPFAnchorStatus(all)
		if err != nil {
			return fmt.Errorf("%v", err)
		}

		// Check if status is nil (no active anchor)
		if statusData == nil {
			fmt.Println(mark("❌ ") + "AuthPF anchor status: inactive")
			fmt.Println("  No active anchor found")
			return nil
		}

		// Parse response as AuthPFAnchorsResponse
		apiResponse, ok := statusData.(*AuthPFAnchorsResponse)
		if !ok {
			return fmt.Errorf("invalid response format")
		}

		// Check if anchors map is empty
		if len(apiResponse.Anchors) == 0 {
			fmt.Println(mark("❌ ") + "AuthPF anchor status: inactive")
			fmt.Println("  No active anchor found")
			return nil
		}

		// Anchor expiry is counted on the server clock, never on the client clock. Prefer
		// the clock the anchor data came with, fall back to the token validation response.
		serverTime := apiResponse.ServerTime
		if serverTime.IsZero() {
			serverTime = validation.serverTime
		}
		if serverTime.IsZero() {
			serverTime = time.Now()
		}
		fmt.Fprint(os.Stderr, clockSkewWarning(serverTime))

		// If --all flag is set, display all anchors
		if all {
			// A null entry in the response unmarshals to nil: it is not a working anchor
			// and must not be counted or dereferenced.
			active := 0
			for _, status := range apiResponse.Anchors {
				if status != nil {
					active++
				}
			}
			if active == 0 {
				fmt.Println(mark("❌ ") + "AuthPF anchor status: inactive")
				fmt.Println("  No active anchor found")
				return nil
			}

			fmt.Println(mark("✅ ") + "AuthPF anchor status: active")
			fmt.Printf("  Total active anchors: %d\n\n", active)
			for key, status := range apiResponse.Anchors {
				fmt.Printf("  Anchor: %s\n", key)
				if status == nil {
					fmt.Println("    (no status reported for this anchor)")
					continue
				}
				fmt.Println(formatAuthPFStatusDetailed(status, serverTime))
			}
		} else {
			// Get the first (and usually only) anchor for the user
			var status *AuthPFStatus
			for _, anchor := range apiResponse.Anchors {
				if anchor == nil {
					continue
				}
				status = anchor
				break
			}

			if status == nil {
				fmt.Println(mark("❌ ") + "AuthPF status: inactive")
				fmt.Println("  No active anchors found")
				return nil
			}

			fmt.Println(formatAuthPFStatus(status, serverTime))
		}
		return nil
	},
}

// copyFlagToViper stores a flag's value as a viper override, and only when the flag was given.
// An absent flag has an empty value, viper lets an override outrank the environment and the CLI
// config, and that combination is how a parameter stops working: leaving -u or -t out used to
// write an empty override and so silence AUTHPF_API_AUTHPF_USERNAME and
// AUTHPF_API_AUTHPF_TIMEOUT altogether.
func copyFlagToViper(cmd *cobra.Command, flagName, viperKey string) {
	if !cmd.Flags().Changed(flagName) {
		return
	}

	value, _ := cmd.Flags().GetString(flagName)
	viper.Set(viperKey, value)
}

func init() {
	// Activate command
	authpfActivateCmd.Flags().StringP("username", "u", "", "Username (optional, defaults to authenticated user)\n(env: "+VIPER_ENV_AUTHPF_USERNAME+")")
	authpfActivateCmd.Flags().StringP("timeout", "t", "", "Timeout duration (e.g., 1h, 30m)\n(env: "+VIPER_ENV_AUTHPF_TIMEOUT+")")

	// Deactivate command
	authpfDeactivateCmd.Flags().StringP("username", "u", "", "Username (optional, defaults to authenticated user)\n(env: "+VIPER_ENV_AUTHPF_USERNAME+")")
	authpfDeactivateCmd.Flags().BoolP("all", "a", false, "Deactivate all anchors")

	// Status command
	authpfStatusCmd.Flags().StringP("username", "u", "", "Username (optional, defaults to authenticated user)\n(env: "+VIPER_ENV_AUTHPF_USERNAME+")")
	authpfStatusCmd.Flags().BoolP("all", "a", false, "Get status for all anchors")

	authpfCmd.AddCommand(authpfActivateCmd)
	authpfCmd.AddCommand(authpfDeactivateCmd)
	authpfCmd.AddCommand(authpfStatusCmd)
}

// activateAuthPFAnchor sends a POST request to activate an authpf anchor
func activateAuthPFAnchor() error {
	// Verify version compatibility before activation
	if err := checkAPIVersionCompatibility(); err != nil {
		return fmt.Errorf("version compatibility check failed: %w", err)
	}
	// Build query parameters
	params := url.Values{}
	if viper.GetString(VIPER_PARAM_AUTHPF_USERNAME) != "" {
		params.Add("authpf_username", viper.GetString(VIPER_PARAM_AUTHPF_USERNAME))
	}
	if viper.GetString(VIPER_PARAM_AUTHPF_TIMEOUT) != "" {
		params.Add("timeout", viper.GetString(VIPER_PARAM_AUTHPF_TIMEOUT))
	}

	// Build URL
	endpoint := viper.GetString(VIPER_PARAM_SERVER) + ENDPOINT_AUTHPF_ACTIVATE
	if len(params) > 0 {
		endpoint += "?" + params.Encode()
	}

	responseBody, responseStatusCode, err := sendRequest(endpoint, METHOD_ENDPOINT_AUTHPF_ACTIVATE)
	if err != nil {
		return err
	}

	if responseStatusCode == http.StatusUnauthorized {
		if err := loginWithStoredCredentials(); err != nil {
			return fmt.Errorf("automatic login failed: %w", err)
		}
		responseBody, responseStatusCode, err = sendRequest(endpoint, METHOD_ENDPOINT_AUTHPF_ACTIVATE)
		if err != nil {
			return err
		}
	}

	// Check status
	if responseStatusCode != http.StatusCreated && responseStatusCode != http.StatusOK {
		return fmt.Errorf("activate failed with status %d: %s", responseStatusCode, string(responseBody))
	}

	return nil
}

// deactivateAuthPFAnchor sends a DELETE request to deactivate an authpf anchor
func deactivateAuthPFAnchor(all bool) error {
	// Verify version compatibility before deactivation
	if err := checkAPIVersionCompatibility(); err != nil {
		return fmt.Errorf("version compatibility check failed: %w", err)
	}
	// Determine endpoint
	endpoint := viper.GetString(VIPER_PARAM_SERVER) + ENDPOINT_AUTHPF_DEACTIVATE
	if all {
		endpoint = viper.GetString(VIPER_PARAM_SERVER) + ENDPOINT_AUTHPF_ALL
	}

	// Build query parameters
	params := url.Values{}
	if viper.GetString(VIPER_PARAM_AUTHPF_USERNAME) != "" && !all {
		params.Add("authpf_username", viper.GetString(VIPER_PARAM_AUTHPF_USERNAME))
	}

	if len(params) > 0 {
		endpoint += "?" + params.Encode()
	}

	responseBody, responseStatusCode, err := sendRequest(endpoint, METHOD_ENDPOINT_AUTHPF_DEACTIVATE)
	if err != nil {
		return err
	}

	// Check status
	if (responseStatusCode != http.StatusAccepted) && (responseStatusCode != http.StatusOK) {
		return fmt.Errorf("deactivate failed with status %d: %s", responseStatusCode, string(responseBody))
	}

	return nil
}

// getAuthPFAnchorStatus sends a GET request to check AuthPF anchor status
func getAuthPFAnchorStatus(all bool) (interface{}, error) {
	var apiResponse AuthPFAnchorsResponse

	// Verify version compatibility before status check
	if err := checkAPIVersionCompatibility(); err != nil {
		return nil, fmt.Errorf("version compatibility check failed: %w", err)
	}
	// Build query parameters
	params := url.Values{}
	if viper.GetString(VIPER_PARAM_AUTHPF_USERNAME) != "" {
		params.Add("authpf_username", viper.GetString(VIPER_PARAM_AUTHPF_USERNAME))
	}

	// Build URL
	endpoint := viper.GetString(VIPER_PARAM_SERVER) + ENDPOINT_AUTHPF_ACTIVATE
	if all {
		endpoint = viper.GetString(VIPER_PARAM_SERVER) + ENDPOINT_AUTHPF_ALL
	}

	if len(params) > 0 {
		endpoint += "?" + params.Encode()
	}

	responseBody, _, err := sendRequest(endpoint, METHOD_ENDPOINT_AUTHPF_VIEW)
	if err != nil {
		return &apiResponse, err
	}

	// Parse response into AuthPFAnchorsResponse
	if err := json.Unmarshal(responseBody, &apiResponse); err != nil {
		return nil, fmt.Errorf("failed to parse response: %w", err)
	}
	apiResponse.sanitize()

	// Return the response with server time for client-side calculations
	return &apiResponse, nil
}

// formatAuthPFStatus formats the status for display
func formatAuthPFStatus(status *AuthPFStatus, serverTime time.Time) string {
	// Format the output
	output := mark("✅ ") + "AuthPF anchor status: active\n"
	output += fmt.Sprintf("  Username: %s\n", status.Username)
	output += fmt.Sprintf("  UserIP: %s\n", status.UserIP)
	output += fmt.Sprintf("  UserID: %d\n", status.UserID)
	output += fmt.Sprintf("  Timeout: %s\n", status.Timeout)

	// Format expire_at timestamp if available
	if !status.ExpiresAt.IsZero() {
		// Use server time for accurate calculation
		timeRemaining := status.ExpiresAt.Sub(serverTime)

		output += fmt.Sprintf("  Expire At: %s\n", status.ExpiresAt.Format("2006-01-02 03:04 PM"))
		output += fmt.Sprintf("  Expire In: %s", formatDuration(timeRemaining))
	}

	return output
}

// formatAuthPFStatusDetailed formats the status for display in a list (with extra indentation)
func formatAuthPFStatusDetailed(status *AuthPFStatus, serverTime time.Time) string {
	// Format the output with extra indentation for list display
	output := fmt.Sprintf("    Username: %s\n", status.Username)
	output += fmt.Sprintf("    UserIP: %s\n", status.UserIP)
	output += fmt.Sprintf("    UserID: %d\n", status.UserID)
	output += fmt.Sprintf("    Timeout: %s\n", status.Timeout)

	// Format expire_at timestamp if available
	if !status.ExpiresAt.IsZero() {
		// Use server time for accurate calculation
		timeRemaining := status.ExpiresAt.Sub(serverTime)

		output += fmt.Sprintf("    Expire At: %s\n", status.ExpiresAt.Format("2006-01-02 03:04 PM"))
		output += fmt.Sprintf("    Expire In: %s\n", formatDuration(timeRemaining))
	}

	return output
}

// formatDuration formats a duration in a human-readable way
func formatDuration(d time.Duration) string {
	if d < 0 {
		return "expired (server time difference)"
	}

	hours := int(d.Hours())
	remainder := d - time.Duration(hours)*time.Hour
	minutes := int(remainder.Minutes())

	if hours > 0 {
		return fmt.Sprintf("%dh %dm", hours, minutes)
	}
	return fmt.Sprintf("%dm", minutes)
}
