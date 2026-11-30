package tray

// Callbacks defines actions triggered by menu bar / system tray interactions.
type Callbacks struct {
	OnShow        func()
	OnToggleProxy func()
	OnQuit        func()
}
