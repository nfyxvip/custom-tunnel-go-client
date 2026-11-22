package proxy

import (
	"reflect"
	"testing"
)

func TestEdgeSwitchesArgs(t *testing.T) {
	cases := []struct {
		name     string
		proxyURL string
		args     []string
		want     []string // nil means no re-exec
	}{
		{
			name:     "absent appends switch last",
			proxyURL: "http://127.0.0.1:10809",
			args:     []string{"tunnel-browser.exe"},
			want:     []string{"tunnel-browser.exe", "--edge-webview-switches=--lang=en-US --proxy-server=http://127.0.0.1:10809"},
		},
		{
			name:     "absent preserves other flags in order",
			proxyURL: "http://127.0.0.1:10809",
			args:     []string{"tunnel-browser.exe", "-sysproxy", "-server", "cloudcone", "-config", "client.yaml"},
			want:     []string{"tunnel-browser.exe", "-sysproxy", "-server", "cloudcone", "-config", "client.yaml", "--edge-webview-switches=--lang=en-US --proxy-server=http://127.0.0.1:10809"},
		},
		{
			name:     "socks-only proxy url",
			proxyURL: "socks5://127.0.0.1:10808",
			args:     []string{"tunnel-browser.exe"},
			want:     []string{"tunnel-browser.exe", "--edge-webview-switches=--lang=en-US --proxy-server=socks5://127.0.0.1:10808"},
		},
		{
			name:     "present with equals form means no re-exec",
			proxyURL: "http://127.0.0.1:10809",
			args:     []string{"tunnel-browser.exe", "--edge-webview-switches=--lang=en-US --proxy-server=http://127.0.0.1:10809"},
			want:     nil,
		},
		{
			name:     "present as bare flag means no re-exec",
			proxyURL: "http://127.0.0.1:10809",
			args:     []string{"tunnel-browser.exe", "--edge-webview-switches"},
			want:     nil,
		},
		{
			name:     "present among other flags means no re-exec",
			proxyURL: "http://127.0.0.1:10809",
			args:     []string{"tunnel-browser.exe", "-sysproxy", "--edge-webview-switches=--lang=en-US --proxy-server=http://127.0.0.1:10809"},
			want:     nil,
		},
		{
			name:     "empty args means no re-exec",
			proxyURL: "http://127.0.0.1:10809",
			args:     []string{},
			want:     nil,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := EdgeSwitchesArgs(c.proxyURL, c.args)
			if !reflect.DeepEqual(got, c.want) {
				t.Fatalf("EdgeSwitchesArgs(%q, %v) = %v, want %v", c.proxyURL, c.args, got, c.want)
			}
		})
	}
}
