// Package auth implements password sign-in and server-side sessions.
package auth

import "errors"

var errHashFormat = errors.New("unsupported password hash")
