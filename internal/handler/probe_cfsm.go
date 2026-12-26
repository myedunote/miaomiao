package handler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"miaomiaowu/internal/storage"
)

// CF-Server-Monitor 的站点前端可能托管在 Pages，需要填写实际 Worker 地址。
func cfsmEndpoint(address string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(address))
	if err != nil || u.Hostname() == "" || (u.Scheme != "https" && u.Scheme != "http") ||
		u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return "", errors.New("请填写 CF-Server-Monitor 的 HTTP(S) Worker 地址，不要包含账号、查询参数或片段")
	}
	u.Path = strings.TrimRight(u.Path, "/")
	if !strings.HasSuffix(u.Path, "/api/servers") {
		u.Path = strings.TrimSuffix(u.Path, "/api") + "/api/servers"
	}
	return u.String(), nil
}

// Omitted means retain the stored password for the same endpoint only.
// An explicit empty string clears it. Never send a saved secret to a new URL.
func cfsmPassword(ctx context.Context, repo *storage.TrafficRepository, address string, supplied *string) (string, error) {
	endpoint, err := cfsmEndpoint(address)
	if err != nil {
		return "", err
	}
	if supplied != nil {
		password := *supplied
		if password != "" && (len(password) < 16 || len(password) > 32 || strings.IndexFunc(password, func(r rune) bool { return r < 33 || r > 126 }) >= 0) {
			return "", errors.New("App 访问口令应为 16 至 32 位可见 ASCII 字符，不含空格")
		}
		return password, nil
	}
	cfg, err := repo.GetProbeConfig(ctx)
	if errors.Is(err, storage.ErrProbeConfigNotFound) {
		return "", nil
	}
	if err != nil {
		return "", errors.New("无法读取已保存的探针配置")
	}
	if cfg.ProbeType == storage.ProbeTypeCFSM {
		if saved, err := cfsmEndpoint(cfg.Address); err == nil && saved == endpoint {
			return cfg.AppPassword, nil
		}
	}
	return "", nil
}

type cfsmServer struct {
	ID     string          `json:"id"`
	Name   string          `json:"name"`
	Limit  json.RawMessage `json:"traffic_limit"`
	Method string          `json:"traffic_calc_type"`
	RX     json.Number     `json:"net_rx_monthly"`
	TX     json.Number     `json:"net_tx_monthly"`
}

// Current panels store GB as a string or number. API.md also shows "1TB".
func cfsmLimitGB(raw json.RawMessage) float64 {
	s := strings.ToUpper(strings.TrimSpace(strings.Trim(string(raw), "\"")))
	scale := 1.0
	switch {
	case strings.HasSuffix(s, "TB"):
		scale = 1024
	case strings.HasSuffix(s, "MB"):
		scale = 1.0 / 1024
	}
	s = strings.TrimSuffix(strings.TrimSuffix(strings.TrimSuffix(s, "GB"), "TB"), "MB")
	n, err := strconv.ParseFloat(strings.TrimSpace(s), 64)
	if err != nil || !(n > 0) || n*scale*bytesPerGigabyte >= math.MaxInt64 {
		return 0
	}
	return n * scale
}

func fetchCFSM(ctx context.Context, client *http.Client, address, password string) ([]cfsmServer, error) {
	endpoint, err := cfsmEndpoint(address)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, errors.New("CF-Server-Monitor 地址无效")
	}
	req.Header.Set("Accept", "application/json")
	if password != "" {
		req.Header.Set("X-App-Password", password)
	}
	// Go forwards custom headers on redirects, even across hosts.
	c := *client
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := c.Do(req)
	if err != nil {
		return nil, fmt.Errorf("CF-Server-Monitor 请求失败: %w", err)
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusUnauthorized, http.StatusForbidden:
		return nil, errors.New("CF-Server-Monitor 拒绝访问，请检查 App 访问口令和站点访问策略")
	default:
		return nil, fmt.Errorf("CF-Server-Monitor 返回 HTTP %d，请检查 Worker 地址", resp.StatusCode)
	}
	var payload struct {
		Servers []cfsmServer `json:"servers"`
	}
	const maxBody = 16 << 20
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil || len(body) > maxBody {
		return nil, errors.New("CF-Server-Monitor 响应读取失败或超过 16 MiB")
	}
	if json.Unmarshal(body, &payload) != nil || payload.Servers == nil {
		return nil, errors.New("未收到 CF-Server-Monitor 服务器列表，请填写 Worker API 地址而非静态前台地址")
	}
	return payload.Servers, nil
}

func (h *probeSyncHandler) fetchCFSMServers(ctx context.Context, address string, supplied *string) ([]probeSyncServer, error) {
	password, err := cfsmPassword(ctx, h.repo, address, supplied)
	if err != nil {
		return nil, err
	}
	servers, err := fetchCFSM(ctx, h.client, address, password)
	if err != nil {
		return nil, err
	}
	result := make([]probeSyncServer, 0, len(servers))
	for _, s := range servers {
		id := strings.TrimSpace(s.ID)
		if id == "" {
			continue
		}
		method := storage.TrafficMethodBoth
		switch strings.ToLower(strings.TrimSpace(s.Method)) {
		case "ul":
			method = storage.TrafficMethodUp
		case "dl":
			method = storage.TrafficMethodDown
		case "max":
			method = storage.TrafficMethodMax
		}
		result = append(result, probeSyncServer{
			ServerID: id, Name: firstNonEmpty(strings.TrimSpace(s.Name), id),
			TrafficMethod: method, MonthlyTrafficGB: cfsmLimitGB(s.Limit),
		})
	}
	return result, nil
}

type probeCounters = struct{ NetIn, NetOut int64 }

func (h *TrafficSummaryHandler) cfsmCounters(ctx context.Context, cfg storage.ProbeConfig) (map[string]probeCounters, error) {
	servers, err := fetchCFSM(ctx, h.client, cfg.Address, cfg.AppPassword)
	if err != nil {
		return nil, err
	}
	observed := make(map[string]probeCounters, len(servers))
	for _, s := range servers {
		observed[strings.TrimSpace(s.ID)] = probeCounters{
			NetIn: max(0, jsonNumberToInt64(s.RX)), NetOut: max(0, jsonNumberToInt64(s.TX)),
		}
	}
	return observed, nil
}

func (h *TrafficSummaryHandler) fetchCFSMTotals(ctx context.Context, cfg storage.ProbeConfig) (int64, int64, int64, error) {
	observed, err := h.cfsmCounters(ctx, cfg)
	if err != nil {
		return 0, 0, 0, err
	}
	var limit, used int64
	for _, srv := range cfg.Servers {
		limit += srv.MonthlyTrafficBytes
		used += probeServerUsage(srv, observed[strings.TrimSpace(srv.ServerID)])
	}
	return limit, max(0, limit-used), used, nil
}
