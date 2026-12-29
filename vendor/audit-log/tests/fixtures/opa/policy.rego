package app.authz

default allow := false

allow if {
	input.user == "alice"
	input.action == "read"
}

roles := ["reader", "writer"]
