package cmd

import (
	"fmt"
	"strings"

	"github.com/spf13/cobra"
)

// envParameter is one environment variable, described for the help screen. The text is wrapped
// by hand because pflag wraps nothing and Cobra prints a Long verbatim. 78 columns is the budget
// these entries and the flag usage lines are counted against, so that a terminal 80 across never
// breaks a word in the middle of a name someone has to type; TestHelpLinesFitATerminal keeps
// every one of them inside it.
type envParameter struct {
	name string
	text string
}

// environmentIntro states the order the sources are consulted in, which is the one question
// everyone reading this list actually has: what happens when flag, variable and configuration
// file all have something to say about the same parameter.
const environmentIntro = `authpf-api-cli takes a parameter from four places, in this order:

  1. the flag on the command line
  2. the environment
  3. ~/.authpf-api-cli/config.yaml, the CLI config
  4. ~/.authpf-api-cli/credentials.yaml, written by the last login

Every variable below stands for the configuration key it names, so a cron
entry or a container sets the server in one line, without a file first.`

// environmentOutro carries what the list cannot say per entry: that the tool never prints any
// of these values, which three further variables are read outside the configuration keys, and
// the one warning the password variable deserves.
const environmentOutro = `An environment variable is read for every command and never written by
one. Nothing in this list is ever printed: values are asked off the
terminal and tokens go only to the server that issued them. Four further
variables are read straight off the environment, with no configuration key
of the same name behind them: LC_ALL, LC_CTYPE and LANG decide whether the
output leads with symbols or with plain words, and HOME names the
directory the CLI config lives in.

An environment variable is readable by your own user and by root, which a
value on the command line is not. A secret given inline still lands in the
shell history of whoever typed it, so where that matters, type the
password with -p of auth login instead.`

// environmentVars is the whole surface, in the order the tool uses it: the credentials first,
// then the transport, then the anchor parameters, then the look of the output.
var environmentVars = []envParameter{
	{VIPER_ENV_SERVER, `URL of the authpf-api server, the api.server key and the -s flag of
      auth login.`},
	{VIPER_ENV_USERNAME, `Username to authenticate as, the api.username key and the -u flag of
      auth login.`},
	{VIPER_ENV_PASSWORD, `Credential to authenticate with, the api.password key. The server
      compares a hash, so this holds the SHA-256 hex digest of the password
      and not the password itself: printf %s "$pw" | sha256sum. Typing it
      with -p of auth login takes the clear text and hashes it itself;
      config.yaml and credentials.yaml do too.`},
	{VIPER_ENV_TOKEN, `JWT to present, the api.token key, overriding the token the last login
      stored. This is how a job that was handed a token elsewhere uses it
      without logging in.`},
	{VIPER_ENV_CACERT, `Certificate authority that signs the server certificate, the
      api.cacert key and the -c flag of auth login.`},
	{VIPER_ENV_INSECURE, `true turns off verification of the server certificate, the
      api.insecure key and the -i flag of auth login. The connection then
      proves nothing about who answers.`},
	{VIPER_ENV_AUTHPF_USERNAME, `Whose anchor authpf activate, deactivate and status act on, the
      api.authpf.username key and the -u flag of those commands. Without it
      the anchor owner is the authenticated user.`},
	{VIPER_ENV_AUTHPF_TIMEOUT, `How long an activated anchor stays in pf, the api.authpf.timeout
      key and the -t flag of authpf activate. Written the way pf reads it:
      30m, 1h, 8h.`},
	{decorationEnv, `Print the status lines without their leading symbols, for a terminal
      that decodes UTF-8 but has no glyphs for them. Any value other than an
      empty string, 0 and false turns this on. The tool reaches the same look
      by itself when LC_ALL, LC_CTYPE or LANG names a codeset older than
      Unicode.`},
}

// environmentHelp renders the list. Rendering rather than one long literal keeps every name in
// exactly one place, so an entry cannot be renamed in its text and keep its old name here.
func environmentHelp() string {
	var b strings.Builder

	b.WriteString(environmentIntro)
	b.WriteString("\n\n")
	for _, parameter := range environmentVars {
		fmt.Fprintf(&b, "  %s\n      %s\n\n", parameter.name, parameter.text)
	}
	b.WriteString(environmentOutro)

	return strings.TrimRight(b.String(), "\n")
}

// environmentCmd is an additional help topic, not a command. With no Run it is never
// executable, which is also what moves it out of "Available Commands" and into the "Additional
// help topics" list of the root screen. Both ways of asking for it work, because Cobra answers
// a non-runnable command with its own help.
var environmentCmd = &cobra.Command{
	Use:     "environment",
	Aliases: []string{"env"},
	Short:   "Environment variables this tool reads",
	Long:    environmentHelp(),
}
