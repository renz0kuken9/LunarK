package main

// Fixed credentials embedded in the public release binary. They make the
// remote one-liner require no credential flags. Anyone with this binary can
// connect to a listener; TLS still encrypts the session, but these values are
// not secret.
const (
	embeddedFingerprint = "27bfac6f23ad0be85d25a5da2e38b1fc85e67682bd0ac1bb13a9509345153082"
	embeddedToken       = "Rs03bfg3vdhjmIT_WKGWHEbFXuf6dxPcaDYtxtQwNEY"
)
