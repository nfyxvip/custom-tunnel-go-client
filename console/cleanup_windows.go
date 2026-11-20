//go:build windows

// 自定义加密隧道 - Go 客户端：本地控制台的浏览器残留清理（仅 Windows）。
// WebView2 的用户数据文件夹是 %APPDATA%\tunnel-browser.exe，所有版本共用；
// 旧版 msedgewebview2.exe 进程没死时，新版窗口会加入旧进程，新的 --proxy-server
// 参数被忽略，请求直连就超时。清理方法：杀掉两个进程，再删掉用户数据文件夹，
// 重开浏览器即可。只清浏览器版残留，不动本客户端（tunnel-client.exe）。
package console

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// cleanupBrowserLeftovers 杀掉 tunnel-browser.exe 和 msedgewebview2.exe，
// 再删 %APPDATA%\tunnel-browser.exe。taskkill 找不到进程时返回“找不到”也算成功。
func cleanupBrowserLeftovers() (string, error) {
	var done []string
	kill := func(name string) {
		cmd := exec.Command("taskkill", "/F", "/IM", name)
		if err := cmd.Run(); err != nil {
			// taskkill 找不到进程时也会报错，当作“本来就没在跑”，不算失败。
			done = append(done, name+" 未在运行")
			return
		}
		done = append(done, name+" 已结束")
	}
	kill("tunnel-browser.exe")
	kill("msedgewebview2.exe")

	appdata := os.Getenv("APPDATA")
	if appdata == "" {
		return "", errors.New("APPDATA 环境变量为空")
	}
	dir := filepath.Join(appdata, "tunnel-browser.exe")
	if err := os.RemoveAll(dir); err != nil {
		return "", fmt.Errorf("删除 %s 失败: %w", dir, err)
	}
	done = append(done, "已删除 "+dir)
	return strings.Join(done, "；"), nil
}
