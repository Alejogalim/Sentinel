package main

import (
	"context"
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
