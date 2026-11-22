package proxy

import "strings"

// EdgeSwitchesArgs builds the argv for re-launching the browser with the
// --edge-webview-switches flag appended, so WebView2 gets the proxy switches
// from the app's own command line. It returns nil when the switch is already
// present in args (the re-exec guard), so the re-launched child does not
// re-exec again.
//
// Background: an elevated app (run as Administrator) has the browser flags
// from the local device environment (WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS
// env var / registry) ignored by WebView2; flags set via code
// (CoreWebView2EnvironmentOptions.AdditionalBrowserArguments) or via the app
// process's own command line are still honored. webview_go passes nil
// environment options to CreateCoreWebView2EnvironmentWithOptions, so the
// command line is the only per-instance channel left that needs no C++
// surgery. The switch value is a single argv token containing a space;
// os.StartProcess quotes it back into one token on Windows.
func EdgeSwitchesArgs(proxyURL string, args []string) []string {
	if len(args) == 0 {
		return nil
	}
	for _, a := range args[1:] {
		if a == "--edge-webview-switches" || strings.HasPrefix(a, "--edge-webview-switches=") {
			return nil
		}
	}
	sw := "--edge-webview-switches=--lang=en-US --proxy-server=" + proxyURL
	out := make([]string, 0, len(args)+1)
	out = append(out, args...)
	out = append(out, sw)
	return out
}
