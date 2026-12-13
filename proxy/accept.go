// 自定义加密隧道 - Go 客户端：代理监听 accept 循环（中-22）。
//
// 旧实现 Accept 出错就打一条日志立刻重试：文件描述符耗尽（EMFILE）
// 这类持续错误下会以全速刷日志、占满 CPU。现在：
//   - 监听器已关闭（net.ErrClosed）→ 返回错误，Serve 退出，
//     main 恢复系统代理后退出，不再空转；
//   - 其他错误指数退避重试（5ms 起、翻倍、上限 1s），成功一次清零；
//   - 日志只在退避档位变化时打（外加每 30 秒一条提醒），不刷屏。
//
// 每连接 handler 在带 recover 的 goroutine 里跑：单个连接处理 panic
// 只关这条连接、打一条日志，不再拖死整个客户端进程（进程死了系统
// 代理还指向它，后果比一条连接断掉严重得多）。
package proxy

import (
	"errors"
	"log"
	"net"
	"time"
)

const (
	acceptBackoffMin = 5 * time.Millisecond
	acceptBackoffMax = time.Second
	// acceptLogInterval：持续 accept 错误时，日志提醒的最小间隔
	// （退避档位变化时不受此限，会立刻打一条带新退避值的日志）。
	acceptLogInterval = 30 * time.Second
)

// acceptBackoff 是 accept 错误的指数退避状态机（可单测）。
type acceptBackoff struct {
	cur       time.Duration // 下一次要睡的时长；0 表示无错误
	lastLog   time.Time
	lastDelay time.Duration // 上次打日志时的退避值
}

// onError 记录一次 accept 错误，返回应睡眠的时长与是否该打日志。
func (b *acceptBackoff) onError(now time.Time) (sleep time.Duration, logIt bool) {
	if b.cur == 0 {
		b.cur = acceptBackoffMin
	} else if b.cur < acceptBackoffMax {
		b.cur *= 2
		if b.cur > acceptBackoffMax {
			b.cur = acceptBackoffMax
		}
	}
	sleep = b.cur
	if b.lastLog.IsZero() || b.cur != b.lastDelay || now.Sub(b.lastLog) >= acceptLogInterval {
		b.lastLog = now
		b.lastDelay = b.cur
		logIt = true
	}
	return sleep, logIt
}

// onSuccess 一次 accept 成功后清零退避。
func (b *acceptBackoff) onSuccess() {
	b.cur = 0
	b.lastDelay = 0
}

// serveAcceptLoop 在 ln 上 accept 并为每条连接起 handler goroutine。
// 监听器关闭时返回该错误；其他 accept 错误退避重试（见文件头）。
func serveAcceptLoop(ln net.Listener, name string, handle func(net.Conn)) error {
	var backoff acceptBackoff
	for {
		c, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return err
			}
			sleep, logIt := backoff.onError(time.Now())
			if logIt {
				log.Printf("%s accept error: %v (retrying with backoff, next in %v)", name, err, sleep)
			}
			time.Sleep(sleep)
			continue
		}
		backoff.onSuccess()
		if tc, ok := c.(*net.TCPConn); ok {
			_ = tc.SetNoDelay(true)
		}
		go serveConn(name, c, handle)
	}
}

// serveConn 跑一条连接的 handler，panic 只关连接不杀进程（中-22）。
func serveConn(name string, c net.Conn, handle func(net.Conn)) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("%s handler panic (connection closed, process kept alive): %v", name, r)
			_ = c.Close()
		}
	}()
	handle(c)
}
