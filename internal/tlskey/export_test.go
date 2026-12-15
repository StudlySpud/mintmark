package tlskey

// SetAfterLoad runs f between the load and the second look at the key file, until the returned
// function restores the default.
func SetAfterLoad(f func()) (restore func()) {
	afterLoad = f
	return func() { afterLoad = func() {} }
}
