package upp

import (
	"bytes"
	"fmt"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/ellanetworks/esim/internal/config"
)

// SGP.22 v2.5 section 2.8.1.1
type PPR string

const (
	PPR1 PPR = "ppr1"
	PPR2 PPR = "ppr2"
)

var PPRs = []PPR{PPR1, PPR2}

// SGP.22 v2.5 section 2.8.1.1
var pprBits = map[PPR]int{PPR1: 1, PPR2: 2}

func (p PPR) Bit() int {
	return pprBits[p]
}

// SGP.22 v2.5 section 5.5.3
type NotificationEvent string

const (
	EventInstall NotificationEvent = "install"
	EventEnable  NotificationEvent = "enable"
	EventDisable NotificationEvent = "disable"
	EventDelete  NotificationEvent = "delete"
)

var NotificationEvents = []NotificationEvent{EventInstall, EventEnable, EventDisable, EventDelete}

// SGP.22 v2.5 section 5.5.3
func (e NotificationEvent) Bit() int {
	return slices.Index(NotificationEvents, e)
}

type NotificationConfig struct {
	Address string              `json:"address"`
	Events  []NotificationEvent `json:"events"`
}

// SGP.22 v2.5 section 5.5.3
type Metadata struct {
	ServiceProviderName string
	ProfileName         string
	Icon                []byte
	ProfileOwner        bool
	PPRs                []PPR
	Notifications       []NotificationConfig
}

// SGP.22 v2.5 section 5.7.15
type IconType int64

const (
	IconJPEG IconType = 0
	IconPNG  IconType = 1
)

const (
	maxServiceProviderName = 32
	maxProfileName         = 64
	MaxIconSize            = 1024
	MaxNotifications       = 8
)

var (
	pngSignature  = []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}
	jpegSignature = []byte{0xff, 0xd8, 0xff}
)

func IconTypeOf(icon []byte) (IconType, bool) {
	switch {
	case bytes.HasPrefix(icon, pngSignature):
		return IconPNG, true
	case bytes.HasPrefix(icon, jpegSignature):
		return IconJPEG, true
	default:
		return 0, false
	}
}

func DefaultNotifications(smdpAddress string) []NotificationConfig {
	if smdpAddress == "" {
		return []NotificationConfig{}
	}

	return []NotificationConfig{{Address: smdpAddress, Events: []NotificationEvent{EventEnable, EventDisable, EventDelete}}}
}

func hasControl(s string) bool {
	return strings.ContainsFunc(s, unicode.IsControl)
}

// SGP.22 v2.5 section 2.8.2
// SGP.22 v2.5 section 5.5.3
func (m Metadata) Validate() error {
	if utf8.RuneCountInString(m.ServiceProviderName) > maxServiceProviderName || hasControl(m.ServiceProviderName) {
		return fieldError("metadata.service_provider_name", ErrMetadataSPN)
	}

	if n := utf8.RuneCountInString(m.ProfileName); n < 1 || n > maxProfileName || hasControl(m.ProfileName) {
		return fieldError("metadata.profile_name", ErrMetadataProfileName)
	}

	if _, ok := IconTypeOf(m.Icon); len(m.Icon) > 0 && (!ok || len(m.Icon) > MaxIconSize) {
		return fieldError("metadata.icon", ErrIcon)
	}

	for _, p := range m.PPRs {
		if !slices.Contains(PPRs, p) {
			return fieldError("metadata.profile_policy_rules", ErrPPR)
		}
	}

	if len(m.PPRs) > 0 && !m.ProfileOwner {
		return fieldError("metadata.profile_policy_rules", ErrPPROwner)
	}

	if len(m.Notifications) > MaxNotifications {
		return fieldError("metadata.notifications", ErrNotificationsTooMany)
	}

	for i, n := range m.Notifications {
		if !config.ValidAddress(n.Address) {
			return fieldError(fmt.Sprintf("metadata.notifications[%d].address", i), ErrNotificationAddress)
		}

		if !validEvents(n.Events) {
			return fieldError(fmt.Sprintf("metadata.notifications[%d].events", i), ErrNotificationEvents)
		}
	}

	return nil
}

func validEvents(events []NotificationEvent) bool {
	for i, e := range events {
		if !slices.Contains(NotificationEvents, e) || slices.Contains(events[:i], e) {
			return false
		}
	}

	return len(events) > 0
}

// SGP.22 v2.5 section 2.8.1.2
func EncodeHomePLMN(imsi string, mncLength int) []byte {
	return encodePLMN(homePLMN(imsi, mncLength))
}
