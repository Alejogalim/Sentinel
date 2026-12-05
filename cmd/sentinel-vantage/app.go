package main

import (
	"context"

	"github.com/wailsapp/wails/v2/pkg/runtime"
)

// App is the Vantage application shell. Feature screens attach their
// bindings here as they are built.
type App struct {
	ctx context.Context
}

// NewApp creates a new App application struct.
func NewApp() *App {
	return &App{}
}

// startup is called when the app starts. The context is saved
// so the Go side can call the runtime methods.
func (a *App) startup(ctx context.Context) {
	a.ctx = ctx
}

// PickFolder opens the OS folder chooser and returns the chosen path, or ""
// when the user cancels. The UI keeps a text field as its fallback for a plain
// browser tab, where there is no Wails runtime to answer this call.
func (a *App) PickFolder() (string, error) {
	if a.ctx == nil {
		return "", nil
	}
	return runtime.OpenDirectoryDialog(a.ctx, runtime.OpenDialogOptions{
		Title: "Choose a folder to protect",
	})
}
