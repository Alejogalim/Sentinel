package main

// App is the struct Wails binds to the frontend.
type App struct{}

// Greet returns a greeting for name.
func (a *App) Greet(name string) string {
	return "hello " + name
}
