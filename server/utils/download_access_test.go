package utils

import (
	"net/url"
	"strings"
	"testing"

	"github.com/spf13/viper"
)

func TestPrivateObjectKey(t *testing.T) {
	key := "MyApp-acme/nightly/darwin/arm64/My App+1.0.0.dmg"
	cases := map[string]struct {
		link string
		want string
	}{
		"private link":            {"https://api.example.com/download?key=" + url.QueryEscape(key), key},
		"link from older API_URL": {"http://old-host:9000/download?key=" + url.QueryEscape(key), key},
		"public link":             {"https://cdn.example.com/public/MyApp-acme/nightly/app.dmg", ""},
		"broken encoding":         {"https://api.example.com/download?key=%zz", ""},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			if got := PrivateObjectKey(tc.link); got != tc.want {
				t.Fatalf("PrivateObjectKey(%q) = %q, want %q", tc.link, got, tc.want)
			}
		})
	}
}

func TestPrivatePathLink(t *testing.T) {
	key := "electron-builder/My App-acme/1.0.0/nightly/darwin/arm64/My App+1.0.0-arm64-mac.zip"
	cases := map[string]struct {
		link string
		want string
	}{
		"private link": {
			"https://api.example.com/download?key=" + url.QueryEscape(key),
			"https://api.example.com/download/electron-builder/My%20App-acme/1.0.0/nightly/darwin/arm64/My%20App+1.0.0-arm64-mac.zip",
		},
		"api under a path prefix": {
			"https://example.com/api/download?key=" + url.QueryEscape("a/b.yml"),
			"https://example.com/api/download/a/b.yml",
		},
		"public link":     {"https://cdn.example.com/public/app.yml", "https://cdn.example.com/public/app.yml"},
		"broken encoding": {"https://api.example.com/download?key=%zz", "https://api.example.com/download?key=%zz"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			got := PrivatePathLink(tc.link)
			if got != tc.want {
				t.Fatalf("PrivatePathLink(%q) = %q, want %q", tc.link, got, tc.want)
			}
			if parsed, err := url.Parse(got); err == nil && PrivateObjectKey(tc.link) != "" && parsed.Path[strings.Index(parsed.Path, "/download/")+len("/download/"):] != PrivateObjectKey(tc.link) {
				t.Fatalf("decoded path %q does not round-trip to key %q", parsed.Path, PrivateObjectKey(tc.link))
			}
		})
	}
}

func TestDefaultDownloadMode(t *testing.T) {
	env := viper.New()
	if got := DefaultDownloadMode(env); got != DownloadModeStrict {
		t.Fatalf("unset flag: got %q, want %q", got, DownloadModeStrict)
	}
	env.Set("ENABLE_PRIVATE_APP_DOWNLOADING", "true")
	if got := DefaultDownloadMode(env); got != DownloadModeUnlisted {
		t.Fatalf("flag true: got %q, want %q", got, DownloadModeUnlisted)
	}
}

func TestValidateDownloadMode(t *testing.T) {
	for _, mode := range []string{DownloadModeUnlisted, DownloadModeStrict} {
		if err := ValidateDownloadMode(mode); err != nil {
			t.Fatalf("%q rejected: %v", mode, err)
		}
	}
	for _, mode := range []string{"", "public", "STRICT"} {
		if err := ValidateDownloadMode(mode); err == nil {
			t.Fatalf("%q accepted", mode)
		}
	}
}

func TestValidatePrivateCdnEdge(t *testing.T) {
	if err := ValidatePrivateCdnEdge(true, true); err == nil {
		t.Fatal("private app with cdn accepted")
	}
	for _, tc := range [][2]bool{{true, false}, {false, true}, {false, false}} {
		if err := ValidatePrivateCdnEdge(tc[0], tc[1]); err != nil {
			t.Fatalf("private=%v cdn=%v rejected: %v", tc[0], tc[1], err)
		}
	}
}
