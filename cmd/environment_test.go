package cmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/spf13/cobra"
)

// helpWidth is the widest line the tool prints on purpose. pflag wraps nothing and Cobra hands a
// Long out verbatim, so the only thing keeping a help screen whole is that somebody counted.
const helpWidth = 78

// envNames pairs every configuration key with the environment name the help screen quotes. The
// rule that turns one into the other lives in initConfig as a prefix and a key replacer, so
// nothing in the code computes these strings and nothing would notice a change there.
var envNames = []struct{ key, env string }{
	{VIPER_PARAM_SERVER, VIPER_ENV_SERVER},
	{VIPER_PARAM_USERNAME, VIPER_ENV_USERNAME},
	{VIPER_PARAM_PASSWORD, VIPER_ENV_PASSWORD},
	{VIPER_PARAM_AUTHPF_TOKEN, VIPER_ENV_TOKEN},
	{VIPER_PARAM_CACERT, VIPER_ENV_CACERT},
	{VIPER_PARAM_INSECURE, VIPER_ENV_INSECURE},
	{VIPER_PARAM_AUTHPF_USERNAME, VIPER_ENV_AUTHPF_USERNAME},
	{VIPER_PARAM_AUTHPF_TIMEOUT, VIPER_ENV_AUTHPF_TIMEOUT},
}

// flagEnvHints names the flags whose value may also come from the environment, and so the ones
// whose usage line has to say so. A flag missing from this list is a flag whose environment
// variable only the manual knows about.
var flagEnvHints = []struct {
	command *cobra.Command
	flag    string
	env     string
}{
	{authLoginCmd, "server", VIPER_ENV_SERVER},
	{authLoginCmd, "username", VIPER_ENV_USERNAME},
	{authLoginCmd, "cacert", VIPER_ENV_CACERT},
	{authLoginCmd, "insecure", VIPER_ENV_INSECURE},
	{authpfActivateCmd, "username", VIPER_ENV_AUTHPF_USERNAME},
	{authpfActivateCmd, "timeout", VIPER_ENV_AUTHPF_TIMEOUT},
	{authpfDeactivateCmd, "username", VIPER_ENV_AUTHPF_USERNAME},
	{authpfStatusCmd, "username", VIPER_ENV_AUTHPF_USERNAME},
}

// TestEnvironmentNamesFollowTheViperRule pins the eight names to the rule initConfig installs:
// the AUTHPF prefix, then the key with every dot turned into an underscore, upper case. Writing
// the rule out again is the point. A prefix or a replacer changed over there has to break here,
// because every name it changes silently un-documented the manual and this help screen. What the
// rule is worth inside the running tool is shown further out: tests/e2e.sh hands
// AUTHPF_API_AUTHPF_USERNAME and AUTHPF_API_TOKEN to the built binary, where an absent flag once
// outranked the environment and both names were read as nothing.
func TestEnvironmentNamesFollowTheViperRule(t *testing.T) {
	for _, name := range envNames {
		want := "AUTHPF_" + strings.ToUpper(strings.ReplaceAll(name.key, ".", "_"))

		if name.env != want {
			t.Errorf("%s is documented as %s, viper reads %s", name.key, name.env, want)
		}
	}
}

// TestEnvironmentTopicIsHelpNotCommand checks the topic stays where it was put. Making it
// runnable would move it into "Available Commands" and give it a Run to keep honest, and a
// hidden one would leave the manual as the only way to find the list.
func TestEnvironmentTopicIsHelpNotCommand(t *testing.T) {
	if environmentCmd.Runnable() {
		t.Error("the environment topic is runnable, so it is listed as a command")
	}
	if !environmentCmd.IsAdditionalHelpTopicCommand() {
		t.Error("the environment topic is not listed under the additional help topics")
	}

	found, _, err := rootCmd.Find([]string{"environment"})
	if err != nil || found != environmentCmd {
		t.Errorf("authpf-api-cli environment does not reach the topic: %v", err)
	}

	alias, _, err := rootCmd.Find([]string{"env"})
	if err != nil || alias != environmentCmd {
		t.Errorf("authpf-api-cli env does not reach the topic: %v", err)
	}
}

// TestEnvironmentHelpNamesEveryVariable is the drift check: the topic has to carry every variable
// the tool reads, which is all eight configuration names plus the one escape hatch viper never
// sees. A variable that left the list would have to have left the tool with it.
func TestEnvironmentHelpNamesEveryVariable(t *testing.T) {
	long := environmentCmd.Long

	for _, name := range envNames {
		if !strings.Contains(long, name.env) {
			t.Errorf("%s is read by the tool but missing from the environment topic", name.env)
		}
	}

	if !strings.Contains(long, decorationEnv) {
		t.Errorf("%s is read by the tool but missing from the environment topic", decorationEnv)
	}

	if len(environmentVars) != len(envNames)+1 {
		t.Errorf("the topic lists %d variables, %d are read by the tool",
			len(environmentVars), len(envNames)+1)
	}

	for _, parameter := range environmentVars {
		if !strings.HasPrefix(parameter.name, "AUTHPF_") {
			t.Errorf("%s is not named after the tool", parameter.name)
		}
		if strings.Contains(parameter.name, ".") || parameter.name != strings.ToUpper(parameter.name) {
			t.Errorf("%s is not a shell variable name", parameter.name)
		}
	}
}

// TestHelpLinesFitATerminal counts what nobody wrapped. The flag screens and the environment
// topic are the only text this tool prints at a width of its own choosing. Runes are counted, not
// bytes: the help talks of printf and $pw today, and the first accent in this text would
// otherwise be reported as three columns too many. What is not counted is the two columns a
// full-width glyph would take in a terminal, because this text holds no glyphs at all.
func TestHelpLinesFitATerminal(t *testing.T) {
	screens := map[string]string{"environment": environmentHelp()}
	for _, hint := range flagEnvHints {
		screens[hint.command.CommandPath()+" flags"] = hint.command.Flags().FlagUsages()
	}

	for name, screen := range screens {
		for i, line := range strings.Split(strings.TrimRight(screen, "\n"), "\n") {
			if width := utf8.RuneCountInString(line); width > helpWidth {
				t.Errorf("%s line %d is %d columns: %s", name, i+1, width, line)
			}
		}
	}
}

// TestParagraphContinuationsLineUpUnderTheirName guards the indent an entry's text is written at.
// environmentHelp puts a name two columns in and its description further right, and the literals
// carry that indent themselves: nothing but this check notices when one side of the pair is
// retyped, and a description that no longer lines up under its name reads like a second name.
// Only the shared depth is pinned, not the number, so widening the indent stays possible.
func TestParagraphContinuationsLineUpUnderTheirName(t *testing.T) {
	const nameIndent = 2

	names := make(map[string]bool, len(environmentVars))
	for _, parameter := range environmentVars {
		names["  "+parameter.name] = true
	}

	descriptionIndent := -1
	inEntry := false
	for i, line := range strings.Split(environmentHelp(), "\n") {
		switch {
		case names[line]:
			inEntry = true
			continue
		case line == "":
			inEntry = false
			continue
		case !inEntry:
			continue
		}

		indent := len(line) - len(strings.TrimLeft(line, " "))
		switch {
		case descriptionIndent == -1:
			descriptionIndent = indent
			if indent <= nameIndent {
				t.Errorf("line %d starts a description at %d spaces, the name above it sits at %d",
					i+1, indent, nameIndent)
			}
		case indent != descriptionIndent:
			t.Errorf("line %d continues at %d spaces, the descriptions before it are at %d: %s",
				i+1, indent, descriptionIndent, line)
		}
	}
}

// TestFlagsNameTheirEnvironmentVariable is half of what makes the hint worth having: a flag that
// gained a viper binding without naming its variable on its own usage line leaves the person
// reading --help to guess, which is the thing this was for.
func TestFlagsNameTheirEnvironmentVariable(t *testing.T) {
	for _, hint := range flagEnvHints {
		flag := hint.command.Flags().Lookup(hint.flag)
		if flag == nil {
			t.Fatalf("%s has no --%s flag", hint.command.CommandPath(), hint.flag)
		}

		if !strings.Contains(flag.Usage, "env: "+hint.env) {
			t.Errorf("--%s of %s takes its value from %s, its usage says %q",
				hint.flag, hint.command.CommandPath(), hint.env, flag.Usage)
		}
	}
}

// TestEnvironmentVariablesAreDocumentedInTheManual keeps the two lists together. The manual is
// the longer prose and the place a person reads when a variable surprises them, so a name that
// only ever appears in the help screen would leave that reader with half the story, and one that
// only ever appears in the manual is the drift this check exists for.
func TestEnvironmentVariablesAreDocumentedInTheManual(t *testing.T) {
	manuals := []string{"authpf-api-cli.md", "authpf-api-cli.1"}

	for _, file := range manuals {
		body, err := os.ReadFile(filepath.Join("..", "manpages", file))
		if err != nil {
			t.Fatalf("cannot read the manual: %v", err)
		}

		for _, parameter := range environmentVars {
			if !strings.Contains(string(body), parameter.name) {
				t.Errorf("%s is missing from %s", parameter.name, file)
			}
		}
	}
}
