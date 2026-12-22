package info

import (
	"net/url"
	"testing"

	db "faynoSync/mongod"
)

func TestBuildArtifactUrlsPrivateElectronBuilderPathForm(t *testing.T) {
	private := func(key string) string {
		return "http://localhost:9000/download?key=" + url.QueryEscape(key)
	}
	artifacts := []db.Artifact{
		{Link: private("electron-builder/app-admin/1.0.1/nightly/darwin/arm64/latest-mac.yml"), Package: ".yml"},
		{Link: private("electron-builder/app-admin/1.0.1/nightly/darwin/arm64/app-1.0.1-arm64-mac.zip"), Package: ".zip"},
		{Link: private("app-admin/nightly/darwin/arm64/app-1.0.1.dmg"), Package: ".dmg"},
		{Link: "http://cdn.example.com/electron-builder/app-admin/1.0.1/nightly/darwin/arm64/app.exe", Package: ".exe"},
	}

	urls := BuildArtifactUrls(artifacts, "darwin", "arm64")

	want := map[string]string{
		"update_url_yml": "http://localhost:9000/download/electron-builder/app-admin/1.0.1/nightly/darwin/arm64/latest-mac.yml",
		"update_url_zip": "http://localhost:9000/download/electron-builder/app-admin/1.0.1/nightly/darwin/arm64/app-1.0.1-arm64-mac.zip",
		"update_url_dmg": private("app-admin/nightly/darwin/arm64/app-1.0.1.dmg"),
		"update_url_exe": "http://cdn.example.com/electron-builder/app-admin/1.0.1/nightly/darwin/arm64/app.exe",
	}
	for key, link := range want {
		if urls[key] != link {
			t.Errorf("%s = %q, want %q", key, urls[key], link)
		}
	}
}
