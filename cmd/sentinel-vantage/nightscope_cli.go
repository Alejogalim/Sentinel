package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"time"

	"github.com/Alejogalim/sentinel/internal/nightscope"
	"github.com/Alejogalim/sentinel/internal/store"
)

// nightscopeDeadline bounds one CLI sweep. It matches Nucleus' own limit, so a
// sweep that works in a script also works from the screen.
const nightscopeDeadline = 6 * time.Minute

// runNightscopeCLI handles `sentinel-vantage nightscope run --app <id|name>`.
// It sweeps in this process, with the store and the environment the app uses,
// which is what makes the pass test checkable from a shell.
func runNightscopeCLI(args []string) int {
	if len(args) == 0 || args[0] != "run" {
		fmt.Fprintln(os.Stderr, "usage: sentinel-vantage nightscope run --app <id|name>")
		return 2
	}
	appRef := ""
	for i := 1; i < len(args); i++ {
		switch args[i] {
		case "--app":
			if i+1 >= len(args) {
				fmt.Fprintln(os.Stderr, "nightscope: --app needs an id or a name")
				return 2
			}
			appRef = args[i+1]
			i++
		default:
			fmt.Fprintf(os.Stderr, "nightscope: unknown argument %q\n", args[i])
			return 2
		}
	}
	if appRef == "" {
		fmt.Fprintln(os.Stderr, "usage: sentinel-vantage nightscope run --app <id|name>")
		return 2
	}

	st, err := store.Open(store.DefaultPath())
	if err != nil {
		fmt.Fprintln(os.Stderr, "nightscope:", err)
		return 1
	}
	defer st.Close()
	if err := nightscopeCheck(context.Background(), st, time.Now()); err != nil {
		fmt.Fprintln(os.Stderr, "nightscope:", err)
		return 3
	}

	ctx, cancel := context.WithTimeout(context.Background(), nightscopeDeadline)
	defer cancel()

	app, err := resolveAppRef(ctx, st, appRef)
	if err != nil {
		fmt.Fprintln(os.Stderr, "nightscope:", err)
		return 1
	}
	set, err := nightscope.LoadSettings(ctx, st)
	if err != nil {
		fmt.Fprintln(os.Stderr, "nightscope:", err)
		return 1
	}
	creds, _, err := nightscope.LoadCredentials()
	if err != nil {
		fmt.Fprintln(os.Stderr, "nightscope:", err)
		return 1
	}

	res, err := nightscope.Run(ctx, st, app.ID, set.Sources(creds), set.Notifier())
	if err != nil {
		fmt.Fprintln(os.Stderr, "nightscope:", err)
		return 1
	}
	out, err := json.MarshalIndent(res, "", "  ")
	if err != nil {
		fmt.Fprintln(os.Stderr, "nightscope:", err)
		return 1
	}
	fmt.Println(string(out))
	return 0
}
