// This file is a fixture with planted violations. It is under testdata, so the
// module walk never reaches it and no guard is red because of it. It exists so
// the guard below can be seen to FAIL, which is the only way to know it can.
package planted

import "crypto/tls"

func config() *tls.Config {
	return &tls.Config{
		// The first planted violation: a floor below TLS 1.2 somewhere that is
		// not the one file allowed to make the older offer.
		MinVersion: tls.VersionTLS10,
		// The second: an RC4 suite named by the library's own constant.
		CipherSuites: []uint16{tls.TLS_RSA_WITH_RC4_128_SHA},
	}
}

func alsoPlanted(c *tls.Config) {
	// The third, because a list built from the library's insecure suites names
	// none of them one by one, and a guard reading only constants would have a
	// hole exactly here.
	for _, s := range tls.InsecureCipherSuites() {
		c.CipherSuites = append(c.CipherSuites, s.ID)
	}
}
