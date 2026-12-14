package upp

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func TestIconTypeOf(t *testing.T) {
	for _, tc := range []struct {
		icon []byte
		want IconType
		ok   bool
	}{
		{pngSignature, IconPNG, true},
		{[]byte{0xff, 0xd8, 0xff, 0xe0}, IconJPEG, true},
		{[]byte("GIF89a"), 0, false},
		{nil, 0, false},
	} {
		if got, ok := IconTypeOf(tc.icon); got != tc.want || ok != tc.ok {
			t.Errorf("IconTypeOf(% x) = %d %t, want %d %t", tc.icon, got, ok, tc.want, tc.ok)
		}
	}
}

func TestEncodeHomePLMN(t *testing.T) {
	if got := EncodeHomePLMN("299810123456789", 2); !bytes.Equal(got, []byte{0x92, 0xf9, 0x18}) {
		t.Fatalf("EncodeHomePLMN = % x", got)
	}

	if got := EncodeHomePLMN("246081123456789", 3); !bytes.Equal(got, []byte{0x42, 0x16, 0x80}) {
		t.Fatalf("EncodeHomePLMN = % x", got)
	}
}

func TestMetadataValidate(t *testing.T) {
	valid := Metadata{
		ServiceProviderName: strings.Repeat("ル", 32), ProfileName: strings.Repeat("x", 64),
		Icon: append(bytes.Clone(pngSignature), make([]byte, MaxIconSize-len(pngSignature))...), ProfileOwner: true,
		PPRs: []PPR{PPR1, PPR2}, Notifications: []NotificationConfig{
			{Address: "smdp.example.com", Events: NotificationEvents},
			{Address: "smdp.example.com:8443", Events: []NotificationEvent{EventEnable}},
		},
	}

	if err := valid.Validate(); err != nil {
		t.Fatal(err)
	}

	for name, tc := range map[string]struct {
		change func(m *Metadata)
		want   error
	}{
		"spn":          {func(m *Metadata) { m.ServiceProviderName += "x" }, ErrMetadataSPN},
		"name empty":   {func(m *Metadata) { m.ProfileName = "" }, ErrMetadataProfileName},
		"name control": {func(m *Metadata) { m.ProfileName = "a\tb" }, ErrMetadataProfileName},
		"icon size":    {func(m *Metadata) { m.Icon = append(m.Icon, 0) }, ErrIcon},
		"icon type":    {func(m *Metadata) { m.Icon = []byte("GIF89a") }, ErrIcon},
		"ppr":          {func(m *Metadata) { m.PPRs = []PPR{"ppr3"} }, ErrPPR},
		"ppr owner":    {func(m *Metadata) { m.ProfileOwner = false }, ErrPPROwner},
		"too many": {func(m *Metadata) {
			for range MaxNotifications {
				m.Notifications = append(m.Notifications, m.Notifications[0])
			}
		}, ErrNotificationsTooMany},
		"address":    {func(m *Metadata) { m.Notifications[0].Address = "smdp" }, ErrNotificationAddress},
		"no events":  {func(m *Metadata) { m.Notifications[0].Events = nil }, ErrNotificationEvents},
		"event":      {func(m *Metadata) { m.Notifications[0].Events = []NotificationEvent{"load"} }, ErrNotificationEvents},
		"same event": {func(m *Metadata) { m.Notifications[1].Events = []NotificationEvent{EventEnable, EventEnable} }, ErrNotificationEvents},
	} {
		t.Run(name, func(t *testing.T) {
			m := valid
			m.Notifications = []NotificationConfig{valid.Notifications[0], valid.Notifications[1]}
			tc.change(&m)

			if err := m.Validate(); !errors.Is(err, tc.want) {
				t.Fatalf("Validate = %v, want %v", err, tc.want)
			}
		})
	}
}
