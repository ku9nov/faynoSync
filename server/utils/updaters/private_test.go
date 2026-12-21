package updaters

import (
	"errors"
	"testing"
)

func TestValidatePrivate(t *testing.T) {
	for _, updater := range []string{"squirrel_windows"} {
		if err := ValidatePrivate(updater, true); !errors.Is(err, ErrPrivateFeedUpdater) {
			t.Errorf("ValidatePrivate(%q, private) = %v, want ErrPrivateFeedUpdater", updater, err)
		}
		if err := ValidatePrivate(updater, false); err != nil {
			t.Errorf("ValidatePrivate(%q, public) = %v, want nil", updater, err)
		}
	}
	for _, updater := range []string{"", "manual", "tauri", "squirrel_darwin", "sparkle", "electron-builder", "velopack"} {
		if err := ValidatePrivate(updater, true); err != nil {
			t.Errorf("ValidatePrivate(%q, private) = %v, want nil", updater, err)
		}
	}
}

func TestValidatePrivateFeedChannel(t *testing.T) {
	files := func(feed string) []string { return []string{feed, "App-1.0.0-nightly-full.nupkg"} }
	cases := []struct {
		name    string
		updater string
		channel string
		files   []string
		private bool
		wantErr bool
	}{
		{"matching channel", "velopack", "stable", files("releases.stable.json"), true, false},
		{"feed named for another channel", "velopack", "stable", files("releases.nightly.json"), true, true},
		{"vpk default channel", "velopack", "stable", files("releases.osx.json"), true, true},
		{"channel case differs", "velopack", "stable", files("releases.Stable.json"), true, true},
		{"public app keeps its names", "velopack", "stable", files("releases.nightly.json"), false, false},
		{"no channels on the instance", "velopack", "", files("releases.osx.json"), true, false},
		{"other updater", "sparkle", "stable", []string{"appcast.nightly.xml"}, true, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidatePrivateFeedChannel(tc.updater, tc.channel, tc.files, tc.private)
			if tc.wantErr != errors.Is(err, ErrPrivateFeedChannel) {
				t.Fatalf("ValidatePrivateFeedChannel = %v, wantErr %v", err, tc.wantErr)
			}
		})
	}
}
