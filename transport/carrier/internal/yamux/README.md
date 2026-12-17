# yamux

[hashicorp/yamux](https://github.com/hashicorp/yamux) v0.1.2, under its own
license (MPL-2.0, `LICENSE`), with one addition: a stream can be made a
*background* one (`Stream.SetBackground`), and any stream can be reset
(`Stream.Reset`). `background.go` is the addition, and the calls into it in
`session.go` and `stream.go` are the only other changes of behavior. Besides
those, a keepalive ping that is not answered in time ends the session only if
nothing else came from the peer meanwhile.

The wire format is unchanged, and a session with no background streams sends
what yamux v0.1.2 does.
