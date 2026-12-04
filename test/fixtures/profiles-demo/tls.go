// Fixture for the national-profile tests: a service mid-migration.
package tls

import "crypto/tls"

var groups = []tls.CurveID{tls.X25519MLKEM768, tls.SecP384r1MLKEM1024}
