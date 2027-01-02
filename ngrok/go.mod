// The ngrok agent, built with the official library of ngrok and kept apart so
// that its dependencies stay out of kvguardd.
module github.com/azrtydxb/Kuvryn-Guard/ngrok

go 1.27.5

require (
	golang.ngrok.com/muxado/v2 v2.1.0
	golang.ngrok.com/ngrok/v2 v2.7.0
)

require (
	github.com/jpillora/backoff v1.1.0 // indirect
	go.uber.org/multierr v1.11.0 // indirect
	golang.org/x/net v0.65.0 // indirect
	google.golang.org/protobuf v1.36.12 // indirect
)
