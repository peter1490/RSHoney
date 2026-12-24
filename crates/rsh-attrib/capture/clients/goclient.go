// A plain net/http client run. Usage: goclient <host> <mode: a|b|h>
// Mode b sets a browser user agent: the header order stays the transport's. Mode h is the
// held-out run: other methods and headers, with and without compression.
package main

import (
	"crypto/tls"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

func main() {
	host, mode := os.Args[1], os.Args[2]
	c := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	do := func(req *http.Request) {
		if mode == "b" {
			req.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64)")
		}
		res, err := c.Do(req)
		if err == nil {
			io.Copy(io.Discard, res.Body)
			res.Body.Close()
		}
	}
	get := func(u string) {
		req, _ := http.NewRequest("GET", u, nil)
		do(req)
	}
	if mode == "h" {
		req, _ := http.NewRequest("HEAD", "http://"+host+"/private/", nil)
		do(req)
		req, _ = http.NewRequest("PUT", "http://"+host+"/upload", strings.NewReader("x"))
		req.Header.Set("Authorization", "Bearer t")
		do(req)
		c = &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DisableCompression: true}}
		get("http://" + host + "/item?id=3")
		return
	}
	get("http://" + host + "/")
	get("http://" + host + "/robots.txt")
	get("https://" + host + "/")
	form := url.Values{"user": {"admin"}, "pass": {"admin"}}
	req, _ := http.NewRequest("POST", "http://"+host+"/login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	do(req)
	req, _ = http.NewRequest("GET", "http://"+host+"/item?id=1", nil)
	req.Header.Set("Accept", "application/json")
	do(req)
}
