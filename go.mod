module github.com/antekonjevic/achatroom-server

go 1.27

require (
	github.com/antekonjevic/achatroom-server/spec/reference/go v0.0.0
	github.com/coder/websocket v1.8.16
	golang.org/x/crypto v0.60.0
)

require (
	golang.org/x/net v0.63.0 // indirect
	golang.org/x/sys v0.50.0 // indirect
	golang.org/x/text v0.44.0 // indirect
)

// Test-only: the end-to-end tests play both phones with the spec's Go reference.
replace github.com/antekonjevic/achatroom-server/spec/reference/go => ./spec/reference/go
