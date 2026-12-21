package updaters

import (
	"errors"
	"faynoSync/server/model"
	"faynoSync/server/utils/updaters/sparkle"
	"faynoSync/server/utils/updaters/velopack"
	"fmt"
	"strings"
)

type FileValidator interface {
	Validate(fileNames []string) error
	IsFeedFile(fileName string) bool
	GetUpdaterType() string
}

type ParamValidator interface {
	ValidateParams(params map[string]interface{}) error
	GetUpdaterType() string
}

// ValidUpdaterTypes contains all valid updater types
var ValidUpdaterTypes = []string{
	"manual",
	"squirrel_darwin",
	"squirrel_windows",
	"sparkle",
	"electron-builder",
	"tauri",
	"velopack",
}

// privateUnsupportedUpdaterTypes cannot send a credential header, so a private app can never serve them its feed.
var privateUnsupportedUpdaterTypes = []string{
	"squirrel_windows",
}

var ErrPrivateFeedUpdater = errors.New("updater is not supported for private apps")

func ValidatePrivate(updaterType string, private bool) error {
	if !private {
		return nil
	}
	for _, unsupported := range privateUnsupportedUpdaterTypes {
		if strings.HasPrefix(updaterType, unsupported) {
			return fmt.Errorf("%w: %s cannot send a download token; use velopack or electron-builder, or a public app", ErrPrivateFeedUpdater, updaterType)
		}
	}
	return nil
}

var ErrPrivateFeedChannel = errors.New("feed is named for another channel")

// A private app's feed is gated by the channel of the version it came with, so a velopack
// feed named for another channel would open that channel's feed to this channel's token.
// Public apps keep accepting such names: their clients may already read the feed by them.
func ValidatePrivateFeedChannel(updaterType, channel string, fileNames []string, private bool) error {
	if !private || channel == "" || updaterType != velopack.UpdaterType {
		return nil
	}
	want := "releases." + channel + ".json"
	for _, name := range fileNames {
		if velopack.IsFeedFile(name) && name != want {
			return fmt.Errorf("%w: %s must be %s for channel %s; pack with vpk --channel %s", ErrPrivateFeedChannel, name, want, channel, channel)
		}
	}
	return nil
}

// ValidateUpdater validates a single updater
func ValidateUpdater(updater model.Updater) error {
	isValid := false
	for _, validType := range ValidUpdaterTypes {
		if updater.Type == validType {
			isValid = true
			break
		}
	}

	if !isValid {
		return fmt.Errorf("invalid updater type: %s. Valid types are: %v", updater.Type, ValidUpdaterTypes)
	}

	return nil
}

func ValidateUpdaters(updaters []model.Updater) error {
	if len(updaters) == 0 {
		return fmt.Errorf("at least one updater is required")
	}

	typeCount := make(map[string]int)
	defaultCount := 0

	for _, updater := range updaters {
		if err := ValidateUpdater(updater); err != nil {
			return err
		}

		typeCount[updater.Type]++
		if updater.Default {
			defaultCount++
		}
	}

	for updaterType, count := range typeCount {
		if count > 1 {
			return fmt.Errorf("duplicate updater type: %s", updaterType)
		}
	}

	if defaultCount == 0 {
		return fmt.Errorf("exactly one updater must be set as default")
	}

	if defaultCount > 1 {
		return fmt.Errorf("only one updater can be set as default")
	}

	return nil
}

func CreateFileValidator(updaterType string) (FileValidator, error) {
	switch {
	case strings.HasPrefix(updaterType, "electron-builder"):
		return &ElectronBuilderFileValidator{updaterType: updaterType}, nil
	case strings.HasPrefix(updaterType, "squirrel_windows"):
		return &SquirrelWindowsFileValidator{updaterType: updaterType}, nil
	case strings.HasPrefix(updaterType, "squirrel_darwin"):
		return &SquirrelDarwinFileValidator{updaterType: updaterType}, nil
	case strings.HasPrefix(updaterType, velopack.UpdaterType):
		return velopack.NewFileValidator(updaterType), nil
	case strings.HasPrefix(updaterType, sparkle.UpdaterType):
		return sparkle.NewFileValidator(updaterType), nil
	default:
		return &NoOpFileValidator{updaterType: updaterType}, nil
	}
}

func CreateParamValidator(updaterType string) (ParamValidator, error) {
	switch {
	case strings.HasPrefix(updaterType, "tauri"):
		return &TauriParamValidator{updaterType: updaterType}, nil
	default:
		return &NoOpParamValidator{updaterType: updaterType}, nil
	}
}

func ValidateFiles(fileNames []string, updaterType string) error {
	if updaterType == "" {
		return nil
	}

	validator, err := CreateFileValidator(updaterType)
	if err != nil {
		return err
	}

	return validator.Validate(fileNames)
}

// IsFeedFile reports whether fileName is the updater's feed file. Unknown or
// empty updaters answer false, so an unrecognised file stays TUF-signable.
func IsFeedFile(fileName string, updaterType string) bool {
	if updaterType == "" {
		return false
	}

	validator, err := CreateFileValidator(updaterType)
	if err != nil {
		return false
	}

	return validator.IsFeedFile(fileName)
}

func ValidateParams(params map[string]interface{}, updaterType string) error {
	if updaterType == "" {
		return nil
	}

	validator, err := CreateParamValidator(updaterType)
	if err != nil {
		return err
	}

	return validator.ValidateParams(params)
}

type NoOpFileValidator struct {
	updaterType string
}

func (v *NoOpFileValidator) Validate(fileNames []string) error {
	return nil
}

func (v *NoOpFileValidator) IsFeedFile(fileName string) bool {
	return false
}

func (v *NoOpFileValidator) GetUpdaterType() string {
	return v.updaterType
}
