package main

// 连接任务 (v0.3.7)：免费连接以前是同步长请求，点完前端干等、没进度、
// 没法取消，最坏情况 (拉清单+注册WARP+两阶段各换5台) 能等十几分钟，
// 真机表现为「卡住不动，也不报日志」。改后台任务：
// 每步进度实时推前端、全流程超时上限、随时可取消、内核日志实时可见。
//
// v0.3.9 任务隔离：每个连接任务带 generation。免费连不通时切到服务器页
// 再点连接，旧任务必须先取消并等它真正退出，新任务才启动；旧任务的
// 进度行/结果/日志一律按 gen 丢弃，不能串到新页面上 (真机 UI 混乱:
// 页面停在免费页、状态卡却已连接服务器，日志里三家内核混在一起)。

import (
	"context"
	"fmt"
	"net/http"
	"sync"
	"time"
)

type connectJob struct {
	mu      sync.Mutex
	running bool
	mode    string
	gen     int64
	stage   string // 当前阶段一句话 (v0.4.1)：进度卡顶部大字显示，不靠翻日志猜
	lines   []string
	result  map[string]any
	// startupNotes 启动时的重要行（如残留代理自愈，v0.6.10）：
	// 立刻进 lines 供未连接时复制，首个连接任务开始时再带上一次，
	// 不被任务开始清日志吞掉；带过后不再重复。
	startupNotes   []string
	startupCarried bool
	cancel         context.CancelFunc
	started        time.Time
	done           chan struct{} // 当前 gen 任务真正退出时关闭
}

var job = &connectJob{}

// logfFor 给某个 gen 的任务用的进度日志；gen 已被新任务取代时直接丢弃，
// 旧任务收尾时写的行不能串进新任务的进度卡。
func (j *connectJob) logfFor(gen int64) func(string, ...any) {
	return func(format string, args ...any) {
		j.mu.Lock()
		defer j.mu.Unlock()
		if j.gen != gen {
			return
		}
		j.lines = append(j.lines, time.Now().Format("15:04:05")+" "+fmt.Sprintf(format, args...))
		if len(j.lines) > 200 {
			j.lines = j.lines[len(j.lines)-200:]
		}
	}
}

// currentLogf 当前 gen 的日志函数（无任务上下文的调用处用，
// 如 kernel.StopAll 内部关系统代理，日志进当前连接步骤）。
func (j *connectJob) currentLogf() func(string, ...any) {
	j.mu.Lock()
	gen := j.gen
	j.mu.Unlock()
	return j.logfFor(gen)
}

// noteStartup 记一行启动说明：立刻进日志缓冲（没连接也能在
// 页面/复制日志里看到），并存 pending，首个连接任务开始时带上。
func (j *connectJob) noteStartup(msg string) {
	line := time.Now().Format("15:04:05") + " " + msg
	j.mu.Lock()
	defer j.mu.Unlock()
	j.startupNotes = append(j.startupNotes, line)
	j.lines = append(j.lines, line)
	if len(j.lines) > 200 {
		j.lines = j.lines[len(j.lines)-200:]
	}
}

// note 记一行与连接任务无关的说明（如橙云域名同步结果，v0.6.14）：
// 进进度日志缓冲，页面日志与一键复制里都看得到。
func (j *connectJob) note(format string, args ...any) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.lines = append(j.lines, time.Now().Format("15:04:05")+" "+fmt.Sprintf(format, args...))
	if len(j.lines) > 200 {
		j.lines = j.lines[len(j.lines)-200:]
	}
}

// stagefFor 阶段播报：既进进度行，也更新顶部阶段大字。
// v0.4.0 真机教训：10:40 usque 连上、10:42:49 openvpn 直连节点，
// 光看内核日志尾巴分不清是 WARP 阶段没生效还是已回退直连
// (WARP 5 台×20 秒≈100 秒，149 秒后大概率已是直连回退第 2-3 台)，
// 阶段必须明说、常驻显示，不能埋在会被截断的日志里。
func (j *connectJob) stagefFor(gen int64) func(string, ...any) {
	return func(format string, args ...any) {
		text := fmt.Sprintf(format, args...)
		j.mu.Lock()
		defer j.mu.Unlock()
		if j.gen != gen {
			return
		}
		j.stage = text
		j.lines = append(j.lines, time.Now().Format("15:04:05")+" "+text)
		if len(j.lines) > 200 {
			j.lines = j.lines[len(j.lines)-200:]
		}
	}
}

// setStageOnly 只更新阶段大字不加进度行 (超时/取消收尾用)
func (j *connectJob) setStageOnly(gen int64, text string) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.gen == gen {
		j.stage = text
	}
}

// jobStart 启动连接任务；已在跑返回 false。timeout 是全流程上限，
// 到点自动取消并杀内核，不无限等。
func jobStart(mode string, timeout time.Duration,
	fn func(ctx context.Context, logf, stagef func(string, ...any)) map[string]any) bool {
	job.mu.Lock()
	if job.running {
		job.mu.Unlock()
		return false
	}
	job.mu.Unlock()
	jobLaunch(mode, timeout, fn)
	return true
}

// jobSupersede 新连接取代旧连接：旧任务在跑就先取消、等它真正退出
// (内核停干净) 再启动新任务，两个任务永不重叠抢内核/改状态。
// 等待期间进度卡切到新模式并明说在停旧连接，前端轮询不会看到
// 「旧任务结束」的假结果去弹框或刷回旧页面。
func jobSupersede(mode string, timeout time.Duration,
	fn func(ctx context.Context, logf, stagef func(string, ...any)) map[string]any) {
	job.mu.Lock()
	if !job.running {
		job.mu.Unlock()
		jobLaunch(mode, timeout, fn)
		return
	}
	oldCancel, oldDone := job.cancel, job.done
	job.gen++ // 先换 gen：旧任务的日志/结果从这一刻起全部作废
	gen := job.gen
	job.mode = mode
	job.stage = "正在停掉上一个连接，停干净再连这个…"
	job.lines = []string{time.Now().Format("15:04:05") + " 正在停掉上一个连接，停干净再连这个…"}
	job.result = nil
	job.started = time.Now()
	job.mu.Unlock()
	if oldCancel != nil {
		oldCancel()
	}
	kernel.StopAll()
	if oldDone != nil {
		select {
		case <-oldDone:
		case <-time.After(15 * time.Second):
			// 旧任务 15 秒还没退干净也启动新任务，但 gen 隔离保证
			// 它收尾时改不了新任务的状态/结果
		}
	}
	jobLaunchGen(gen, mode, timeout, fn)
}

func jobLaunch(mode string, timeout time.Duration,
	fn func(ctx context.Context, logf, stagef func(string, ...any)) map[string]any) {
	job.mu.Lock()
	job.gen++
	gen := job.gen
	job.mu.Unlock()
	jobLaunchGen(gen, mode, timeout, fn)
}

func jobLaunchGen(gen int64, mode string, timeout time.Duration,
	fn func(ctx context.Context, logf, stagef func(string, ...any)) map[string]any) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	done := make(chan struct{})
	job.mu.Lock()
	if job.gen != gen { // 等待期间又被更新的任务取代
		job.mu.Unlock()
		cancel()
		close(done)
		return
	}
	job.running = true
	job.mode = mode
	job.stage = "准备中…"

	if len(job.lines) == 0 || job.result != nil {
		job.lines = nil
	}
	// 启动说明（如残留代理自愈）带进首个连接任务日志 (v0.6.10)：
	// 上面清日志时它不在 lines 里就补上，已在（未清）就不重复。
	if !job.startupCarried && len(job.startupNotes) > 0 {
		job.startupCarried = true
		present := map[string]bool{}
		for _, l := range job.lines {
			present[l] = true
		}
		var carry []string
		for _, n := range job.startupNotes {
			if !present[n] {
				carry = append(carry, n)
			}
		}
		job.lines = append(carry, job.lines...)
	}
	job.result = nil
	job.cancel = cancel
	job.started = time.Now()
	job.done = done
	job.mu.Unlock()
	kernel.resetLogs() // 新任务日志从零开始，上一模式的内核日志不串台
	logf := job.logfFor(gen)
	stagef := job.stagefFor(gen)
	go func() {
		defer close(done)
		res := fn(ctx, logf, stagef)
		if ctx.Err() == context.DeadlineExceeded {
			job.setStageOnly(gen, "⏰ 连接超时，已自动停下")
			logf("⏰ 超过 %s 还没连上，自动停下（不无限等），可以再点一次或换个时间", timeout.Round(time.Second))
			if res == nil || res["ok"] != true {
				res = map[string]any{"ok": false,
					"error": fmt.Sprintf("连接超时（全流程上限 %s），已自动停下。看下面进度日志定位卡在哪一步", timeout.Round(time.Second))}
			}
		} else if ctx.Err() == context.Canceled {
			job.setStageOnly(gen, "✋ 已取消连接")
			logf("✋ 已取消连接，内核都停了")
			if res == nil || res["ok"] != true {
				res = map[string]any{"ok": false, "error": "已取消连接", "cancelled": true}
			}
		}
		if ctx.Err() == nil && (res == nil || res["ok"] != true) {
			// 连接失败阶段大字明说没连上，不留最后一条试连/旧成功文案
			job.setStageOnly(gen, "❌ 没连上，看下面日志定位")
		}
		cancel()
		job.mu.Lock()
		if job.gen == gen { // 已被取代的旧任务不许改新任务状态
			job.running = false
			job.result = res
			job.cancel = nil
		}
		job.mu.Unlock()
	}()
}

// clearProgress 断开后立即清进度区 (v0.6.20-beta)：旧版断开只清顶部
// 状态，stage/lines/result 还挂着上次「✅ 已连上…出口 x」，删光配置
// 也照样显示，与顶部「还没连上」自相矛盾 (2026-12-30 真机截图)。
// gen 递增作废旧任务日志通道，迟到的行写不回来；启动说明保留，
// 下次连接再带上，不丢残留代理自愈那行。
func (j *connectJob) clearProgress() {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.gen++
	j.running = false
	j.mode = ""
	j.stage = ""
	j.lines = nil
	j.result = nil
	j.cancel = nil
	j.started = time.Time{}
	if len(j.startupNotes) > 0 {
		j.startupCarried = false
	}
}

// clearStaleSuccessProgress 未连接时清掉残留的成功文案：删组/删节点/
// 切页时用，连接失败的日志留着供反馈，只清「✅ 已连上」这种假状态。
func (j *connectJob) clearStaleSuccessProgress() {
	j.mu.Lock()
	stale := !j.running && len(j.stage) >= 3 && j.stage[:3] == "✅"
	j.mu.Unlock()
	if stale {
		j.clearProgress()
	}
}

// jobCancel 取消正在跑的连接：取消上下文 + 立刻杀内核解阻塞
func jobCancel() bool {
	job.mu.Lock()
	cancel := job.cancel
	running := job.running
	gen := job.gen
	job.mu.Unlock()
	if !running || cancel == nil {
		return false
	}
	job.logfFor(gen)("✋ 收到取消，正在停内核…")
	cancel()
	kernel.StopAll()
	return true
}

// jobCancelIfMode 切页隔离：正在跑的任务属于别的模式就取消它。
// 免费连不通切到服务器页，免费任务不能在后台继续跑、继续改状态。
func jobCancelIfMode(tab string) bool {
	job.mu.Lock()
	running, mode := job.running, job.mode
	job.mu.Unlock()
	if running && (tab == "free" || tab == "server") && mode != tab {
		return jobCancel()
	}
	return false
}

func jobRunning() bool {
	job.mu.Lock()
	defer job.mu.Unlock()
	return job.running
}

// jobSnapshot 状态卡/页面一致性用：当前任务模式与 gen
func jobSnapshot() (bool, string, int64) {
	job.mu.Lock()
	defer job.mu.Unlock()
	return job.running, job.mode, job.gen
}

// apiProgress 前端轮询：进度行 + 本模式的内核日志尾巴。
// 日志按来源分：免费只给 openvpn/usque，服务器只给 mihomo，
// 上一模式的日志不混进来误导定位 (v0.3.8 真机三家日志同屏)。
func apiProgress(w http.ResponseWriter, r *http.Request) {
	job.mu.Lock()
	lines := append([]string(nil), job.lines...)
	out := map[string]any{
		"running": job.running, "mode": job.mode, "gen": job.gen, "lines": lines,
		"stage": job.stage, "result": job.result,
	}
	if !job.started.IsZero() {
		out["elapsed_sec"] = int(time.Since(job.started).Seconds())
	}
	mode := job.mode
	job.mu.Unlock()
	out["openvpn_log"], out["usque_log"], out["mihomo_log"], out["forwarder_log"] = "", "", "", ""
	switch mode {
	case "free":
		// v0.4.1 全程保留：两阶段最多 10 台，每台 openvpn 约 15 行，
		// 旧版尾巴 20 行只剩最后 1-2 台，WARP 段转发器成败全被截掉，
		// 真机只能看到直连尾巴误判。400 行覆盖全程 (任务开始才清日志)。
		out["openvpn_log"] = kernel.logTailN("openvpn", 400)
		out["usque_log"] = kernel.logTailN("usque", 200)
		// 转发器行单独抽出必显：不随 openvpn 尾巴截断而消失
		out["forwarder_log"] = kernel.forwarderLines(60)
	case "server":
		out["mihomo_log"] = kernel.logTailN("mihomo", 200)
	}
	jsonOut(w, out)
}

func apiCancelConnect(w http.ResponseWriter, r *http.Request) {
	jsonOut(w, map[string]any{"ok": jobCancel()})
}
