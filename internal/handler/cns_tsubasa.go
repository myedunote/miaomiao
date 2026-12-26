package handler

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/MMWOrg/mmwX-plugins/proxyparser"
	"github.com/MMWOrg/mmwX-plugins/proxyparser/substore"
)

const defaultCNSPort = 23333

// 聊天工具复制的 Markdown 源文本可能把协议分隔符写成 cns\://。
var escapedCustomScheme = regexp.MustCompile(`(?i)(cns|tsubasa)\\://`)

func unescapeCustomScheme(text string) string {
	if !strings.Contains(text, "\\://") {
		return text
	}
	return escapedCustomScheme.ReplaceAllString(text, "$1://")
}

func cleanCustomURIText(s string) string {
	return strings.Map(func(r rune) rune {
		switch r {
		case '\uFEFF', '\u200B', '\u200C', '\u200D', '\u2060':
			return -1
		default:
			return r
		}
	}, s)
}

func trimURIWrappingPunctuation(s string) string {
	s = strings.TrimSpace(s)
	for len(s) > 0 {
		last := s[len(s)-1]
		if last == '`' || last == '"' || last == '\'' || last == ',' || last == ';' || last == '>' || last == ')' {
			s = strings.TrimSpace(s[:len(s)-1])
			continue
		}
		break
	}
	return s
}

func isCNSURI(line string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(cleanCustomURIText(line))), "cns://")
}

func isTsubasaURI(line string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(cleanCustomURIText(line))), "tsubasa://")
}

func isTsubasaImportV1URI(line string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(cleanCustomURIText(line))), "tsubasa://import/v1/")
}

func isCustomProtocolURI(line string) bool {
	return isCNSURI(line) || isTsubasaURI(line)
}

func findSchemeIndexInLine(line, schemePrefix string) int {
	lower := strings.ToLower(line)
	idx := strings.Index(lower, schemePrefix)
	if idx < 0 {
		return -1
	}
	if idx == 0 {
		return 0
	}
	// 如果该行本身已经是另一个 scheme:// 链接（例如 https://...?url=cns://...），不要错误截断。
	if firstScheme := strings.Index(lower, "://"); firstScheme >= 0 && firstScheme < idx {
		return -1
	}
	prev := rune(line[idx-1])
	if unicode.IsLetter(prev) || unicode.IsDigit(prev) {
		return -1
	}
	return idx
}

// extractCustomProtocolURI 从可能带前缀标签（如 "Tsubasa: tsubasa://..."、"- cns://..."）的行中提取自定义协议 URI。
func extractCustomProtocolURI(raw string) (string, bool) {
	cleaned := strings.TrimSpace(cleanCustomURIText(raw))
	if cleaned == "" {
		return "", false
	}
	if isCustomProtocolURI(cleaned) {
		return trimURIWrappingPunctuation(cleaned), true
	}
	cnsIdx := findSchemeIndexInLine(cleaned, "cns://")
	tsIdx := findSchemeIndexInLine(cleaned, "tsubasa://")
	idx := -1
	switch {
	case cnsIdx >= 0 && tsIdx >= 0:
		if cnsIdx < tsIdx {
			idx = cnsIdx
		} else {
			idx = tsIdx
		}
	case cnsIdx >= 0:
		idx = cnsIdx
	case tsIdx >= 0:
		idx = tsIdx
	}
	if idx < 0 {
		return "", false
	}
	return trimURIWrappingPunctuation(cleaned[idx:]), true
}

func isBase64ContinuationLine(line string) bool {
	s := strings.TrimSpace(cleanCustomURIText(line))
	if s == "" || strings.Contains(s, "://") {
		return false
	}
	if strings.HasPrefix(s, "#") || strings.HasPrefix(s, ";") || strings.HasPrefix(s, "[") {
		return false
	}
	seenPad := false
	for _, r := range s {
		if (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '+' || r == '/' {
			if seenPad {
				return false
			}
			continue
		}
		if r == '=' {
			seenPad = true
			continue
		}
		return false
	}
	return true
}

func isCompleteTsubasaImportV1(uri string) bool {
	if !isTsubasaImportV1URI(uri) {
		return false
	}
	prefixLen := len("tsubasa://import/v1/")
	encoded := strings.TrimSpace(cleanCustomURIText(uri)[prefixLen:])
	if idx := strings.IndexAny(encoded, "?#"); idx >= 0 {
		encoded = encoded[:idx]
	}
	rawJSON, err := decodeBase64Flexible(encoded)
	if err != nil {
		return false
	}
	var obj map[string]any
	return json.Unmarshal(rawJSON, &obj) == nil && len(obj) > 0
}

// splitMultipleCustomURIsOnLine 拆分同一行中以空白分隔的多条 cns:// 或 tsubasa:// 链接。
func splitMultipleCustomURIsOnLine(line string) []string {
	lower := strings.ToLower(line)
	var starts []int
	for i := 0; i < len(lower); i++ {
		if strings.HasPrefix(lower[i:], "tsubasa://") || strings.HasPrefix(lower[i:], "cns://") {
			if i == 0 || unicode.IsSpace(rune(line[i-1])) {
				starts = append(starts, i)
			}
		}
	}
	if len(starts) <= 1 {
		return []string{line}
	}
	out := make([]string, 0, len(starts))
	for i, start := range starts {
		end := len(line)
		if i+1 < len(starts) {
			end = starts[i+1]
		}
		if part := trimURIWrappingPunctuation(line[start:end]); part != "" {
			out = append(out, part)
		}
	}
	return out
}

// normalizeSubscriptionLines 预处理多行节点文本：清理不可见字符、合并折行的 tsubasa://import/v1/ 续行、
// 识别带前缀标签的 cns:// / tsubasa:// 行，以及同一行中以空白分隔的多条自定义 URI。
func normalizeSubscriptionLines(text string) []string {
	cleanedText := unescapeCustomScheme(cleanCustomURIText(text))
	rawLines := strings.FieldsFunc(cleanedText, func(r rune) bool { return r == '\n' || r == '\r' })
	merged := make([]string, 0, len(rawLines))
	for _, rawLine := range rawLines {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if len(merged) > 0 && isTsubasaImportV1URI(merged[len(merged)-1]) && !isCompleteTsubasaImportV1(merged[len(merged)-1]) && isBase64ContinuationLine(line) {
			merged[len(merged)-1] += line
			continue
		}
		if extracted, ok := extractCustomProtocolURI(line); ok {
			merged = append(merged, splitMultipleCustomURIsOnLine(extracted)...)
			continue
		}
		if strings.HasPrefix(line, "[") {
			continue // Surge INI 分区标题
		}
		merged = append(merged, line)
	}
	return merged
}

func parseCustomBool(raw string) (bool, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "1", "true", "yes", "on":
		return true, true
	case "0", "false", "no", "off":
		return false, true
	default:
		return false, false
	}
}

func decodeBase64Flexible(s string) ([]byte, error) {
	compact := strings.Join(strings.Fields(cleanCustomURIText(s)), "")
	if compact == "" {
		return nil, errors.New("empty base64")
	}
	for _, enc := range []*base64.Encoding{
		base64.RawURLEncoding,
		base64.URLEncoding,
		base64.RawStdEncoding,
		base64.StdEncoding,
	} {
		if dec, err := enc.DecodeString(compact); err == nil {
			return dec, nil
		}
	}
	return nil, errors.New("invalid base64")
}

func safePercentUnescape(s string) string {
	if s == "" {
		return ""
	}
	if decoded, err := url.PathUnescape(s); err == nil {
		return decoded
	}
	return s
}

func safeQueryUnescape(s string) string {
	if s == "" {
		return ""
	}
	if decoded, err := url.QueryUnescape(s); err == nil {
		return decoded
	}
	return s
}

func parseLenientQuery(rawQuery string) url.Values {
	if rawQuery == "" {
		return url.Values{}
	}
	if q, err := url.ParseQuery(rawQuery); err == nil {
		return q
	}
	q := url.Values{}
	for _, pair := range strings.Split(rawQuery, "&") {
		if pair == "" {
			continue
		}
		k, v, hasEq := strings.Cut(pair, "=")
		key := safeQueryUnescape(k)
		if key == "" {
			continue
		}
		val := ""
		if hasEq {
			val = safeQueryUnescape(v)
		}
		q.Add(key, val)
	}
	return q
}

// parseLenientSchemeURL 解析 cns:// 或 tsubasa:// 链接。
// 优先使用标准 url.Parse；若密码或 #fragment 中含未编码的 % / @ / 空格导致 url.Parse 报错，则按语义安全拆解。
func parseLenientSchemeURL(raw, expectedScheme string) (userInfo, hostPort, rawQuery, fragment string, err error) {
	trimmed := strings.TrimSpace(cleanCustomURIText(raw))
	prefix := strings.ToLower(expectedScheme) + "://"
	if !strings.HasPrefix(strings.ToLower(trimmed), prefix) {
		return "", "", "", "", fmt.Errorf("not a %s:// URI", expectedScheme)
	}
	if u, perr := url.Parse(trimmed); perr == nil && strings.EqualFold(u.Scheme, expectedScheme) && u.Host != "" {
		if u.User != nil {
			userInfo = u.User.Username()
			if suffix, ok := u.User.Password(); ok {
				userInfo += ":" + suffix
			}
		}
		return userInfo, u.Host, u.RawQuery, u.Fragment, nil
	}

	rest := trimmed[len(prefix):]
	if hashIdx := strings.IndexByte(rest, '#'); hashIdx >= 0 {
		fragment = safePercentUnescape(rest[hashIdx+1:])
		rest = rest[:hashIdx]
	}
	if qIdx := strings.IndexByte(rest, '?'); qIdx >= 0 {
		rawQuery = rest[qIdx+1:]
		rest = rest[:qIdx]
	}
	if slashIdx := strings.IndexByte(rest, '/'); slashIdx >= 0 {
		rest = rest[:slashIdx]
	}
	authority := strings.TrimSpace(rest)
	if atIdx := strings.LastIndexByte(authority, '@'); atIdx >= 0 {
		userInfo = safePercentUnescape(authority[:atIdx])
		hostPort = strings.TrimSpace(authority[atIdx+1:])
	} else {
		hostPort = authority
	}
	if hostPort == "" {
		return "", "", "", "", fmt.Errorf("%s URI missing host", expectedScheme)
	}
	return userInfo, hostPort, rawQuery, fragment, nil
}

// normalizeTsubasaPortRange 校验并规范化端口跳跃范围，规则与 NekoBox TsubasaPortInput.range 对齐：
// 必须为 "start-end" 且 1 <= start < end <= 65535；非法值（如单端口或起止相等）返回 ok=false。
func normalizeTsubasaPortRange(raw string) (normalized string, startPort int, ok bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", 0, false
	}
	startStr, endStr, hasDash := strings.Cut(trimmed, "-")
	if !hasDash {
		return "", 0, false
	}
	start, err1 := strconv.Atoi(strings.TrimSpace(startStr))
	end, err2 := strconv.Atoi(strings.TrimSpace(endStr))
	if err1 != nil || err2 != nil || start < 1 || start > 65535 || end <= start || end > 65535 {
		return "", 0, false
	}
	return fmt.Sprintf("%d-%d", start, end), start, true
}

// parseTsubasaEndpoint 解析 host:port 或 host:start-end（含 IPv6 方括号形式）。
func parseTsubasaEndpoint(raw string) (host string, port int, inlineRange string, err error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", 0, "", errors.New("empty server endpoint")
	}
	var portPart string
	if strings.HasPrefix(trimmed, "[") {
		closeIdx := strings.IndexByte(trimmed, ']')
		if closeIdx <= 1 || closeIdx+1 >= len(trimmed) || trimmed[closeIdx+1] != ':' {
			return "", 0, "", fmt.Errorf("invalid IPv6 endpoint %q", raw)
		}
		host = strings.TrimSpace(trimmed[1:closeIdx])
		portPart = strings.TrimSpace(trimmed[closeIdx+2:])
	} else {
		colon := strings.LastIndexByte(trimmed, ':')
		if colon <= 0 || colon+1 >= len(trimmed) {
			return "", 0, "", fmt.Errorf("server must be host:port: %q", raw)
		}
		host = strings.TrimSpace(trimmed[:colon])
		portPart = strings.TrimSpace(trimmed[colon+1:])
	}
	if host == "" {
		return "", 0, "", fmt.Errorf("missing host in %q", raw)
	}
	if normRange, start, ok := normalizeTsubasaPortRange(portPart); ok {
		return host, start, normRange, nil
	}
	p, perr := strconv.Atoi(portPart)
	if perr != nil || p < 1 || p > 65535 {
		return "", 0, "", fmt.Errorf("invalid port %q", portPart)
	}
	return host, p, "", nil
}

// parseCNSHeadersParam 解析 cns:// 的 headers 查询参数：
// 兼容 NekoBox/mihomo 的按行 "Key: Value" 文本，以及历史版本写出的 JSON 对象。
func parseCNSHeadersParam(raw string) (map[string]string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}
	if strings.HasPrefix(trimmed, "{") {
		var parsed map[string]any
		if err := json.Unmarshal([]byte(trimmed), &parsed); err != nil {
			return nil, fmt.Errorf("invalid cns headers JSON: %w", err)
		}
		headers := make(map[string]string, len(parsed))
		for k, v := range parsed {
			if strings.TrimSpace(k) == "" || v == nil {
				continue
			}
			headers[k] = fmt.Sprintf("%v", v)
		}
		return headers, nil
	}
	headers := map[string]string{}
	for _, line := range strings.FieldsFunc(trimmed, func(r rune) bool { return r == '\n' || r == '\r' }) {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		idx := strings.Index(line, ":")
		if idx <= 0 {
			continue
		}
		k := strings.TrimSpace(line[:idx])
		v := strings.TrimSpace(line[idx+1:])
		if k != "" {
			headers[k] = v
		}
	}
	return headers, nil
}

// parseCNSURI 解析 cns:// 分享链接，字段对齐 mihomo-Alpha 的 CnsOption 与 NekoBox CnsFmt：
//
//	cns://[password@]server[:port][?key=Meng&flag=httpUDP&udp=1&host=camouflage.example&headers=...]#name
func parseCNSURI(raw string) (map[string]any, error) {
	password, hostPort, rawQuery, fragment, err := parseLenientSchemeURL(raw, "cns")
	if err != nil {
		return nil, fmt.Errorf("invalid cns URI: %w", err)
	}

	var (
		host string
		port int
	)
	if h, portStr, splitErr := net.SplitHostPort(hostPort); splitErr == nil {
		if h == "" {
			return nil, fmt.Errorf("cns URI missing host: %q", hostPort)
		}
		p, perr := strconv.Atoi(strings.TrimSpace(portStr))
		if perr != nil || p < 1 || p > 65535 {
			return nil, fmt.Errorf("invalid cns port: %q", portStr)
		}
		host = h
		port = p
	} else {
		// 兼容省略端口的 cns://[pw@]host 写法，默认端口与 NekoBox CnsFmt 保持一致（23333）
		candidate := strings.TrimSpace(hostPort)
		if strings.HasPrefix(candidate, "[") && strings.HasSuffix(candidate, "]") {
			candidate = strings.TrimSpace(candidate[1 : len(candidate)-1])
		} else if strings.Contains(candidate, ":") {
			return nil, fmt.Errorf("cns URI server must be host:port: %q", hostPort)
		}
		if candidate == "" {
			return nil, errors.New("cns URI missing host")
		}
		host = candidate
		port = defaultCNSPort
	}

	q := parseLenientQuery(rawQuery)
	if password == "" {
		password = q.Get("password")
	}

	name := strings.TrimSpace(fragment)
	if name == "" {
		name = net.JoinHostPort(host, strconv.Itoa(port))
	}

	proxy := map[string]any{
		"name":   name,
		"type":   "cns",
		"server": host,
		"port":   port,
	}

	if password != "" {
		proxy["password"] = password
	}
	if key := strings.TrimSpace(q.Get("key")); key != "" {
		proxy["key"] = key
	}
	if flag := strings.TrimSpace(q.Get("flag")); flag != "" {
		proxy["flag"] = flag
	}
	if udpRaw := q.Get("udp"); udpRaw != "" {
		if udpVal, ok := parseCustomBool(udpRaw); ok {
			proxy["udp"] = udpVal
		}
	}

	headers := map[string]any{}
	if headersRaw := strings.TrimSpace(q.Get("headers")); headersRaw != "" {
		parsed, err := parseCNSHeadersParam(headersRaw)
		if err != nil {
			return nil, err
		}
		for k, v := range parsed {
			if strings.TrimSpace(k) != "" {
				headers[k] = v
			}
		}
	}
	for k, vals := range q {
		if strings.HasPrefix(strings.ToLower(k), "header.") && len(vals) > 0 {
			hk := strings.TrimSpace(k[len("header."):])
			if hk != "" {
				headers[hk] = vals[0]
			}
		}
	}
	if hostHeader := strings.TrimSpace(q.Get("host")); hostHeader != "" {
		hasHost := false
		for k := range headers {
			if strings.EqualFold(k, "Host") {
				hasHost = true
				break
			}
		}
		if !hasHost {
			headers["Host"] = hostHeader
		}
	}
	if len(headers) > 0 {
		proxy["headers"] = headers
	}

	return proxy, nil
}

// encodeCNSURI 将 Clash 风格的 CNS 节点编码为 cns:// 分享链接。
func encodeCNSURI(proxy map[string]any) (string, error) {
	server := proxyStringField(proxy, "server")
	port := proxyIntField(proxy, "port")
	if server == "" || port <= 0 {
		return "", errors.New("cns proxy missing server or port")
	}

	u := url.URL{
		Scheme:   "cns",
		Host:     net.JoinHostPort(server, strconv.Itoa(port)),
		Fragment: proxyStringField(proxy, "name"),
	}
	if u.Fragment == "" {
		u.Fragment = u.Host
	}
	if pw := proxyStringField(proxy, "password"); pw != "" {
		u.User = url.User(pw)
	}

	q := url.Values{}
	if key := proxyStringField(proxy, "key"); key != "" {
		q.Set("key", key)
	}
	if flag := proxyStringField(proxy, "flag"); flag != "" {
		q.Set("flag", flag)
	}
	if udp, ok := proxyBoolField(proxy, "udp"); ok {
		if udp {
			q.Set("udp", "1")
		} else {
			q.Set("udp", "0")
		}
	}
	if headers := proxyStringMapField(proxy, "headers"); len(headers) > 0 {
		keys := make([]string, 0, len(headers))
		for k := range headers {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		if len(keys) == 1 && strings.EqualFold(keys[0], "Host") {
			q.Set("host", headers[keys[0]])
		} else {
			// NekoBox 的 parseCns 用 HttpPatch.parseHeaders 解析,只认按行 "Key: Value" 文本
			lines := make([]string, 0, len(keys))
			for _, k := range keys {
				lines = append(lines, k+": "+headers[k])
			}
			q.Set("headers", strings.Join(lines, "\n"))
		}
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
}

type tsubasaImportV1Payload struct {
	V              int      `json:"v"`
	Name           string   `json:"name"`
	Servers        []string `json:"servers"`
	Password       string   `json:"password"`
	FEC            *bool    `json:"fec,omitempty"`
	Obfs           *bool    `json:"obfs,omitempty"`
	ObfsPrefix     string   `json:"obfsPrefix,omitempty"`
	Paths          int      `json:"paths,omitempty"`
	PortRange      string   `json:"portRange,omitempty"`
	PortHopSeconds int      `json:"portHopSeconds,omitempty"`
	Transport      string   `json:"transport,omitempty"`
	SNI            string   `json:"sni,omitempty"`
	Look           string   `json:"look,omitempty"`
	Via            string   `json:"via,omitempty"`
	IP             string   `json:"ip,omitempty"`
}

// parseTsubasaURI 解析 tsubasa 分享链接，同时支持：
//  1. 一键部署 / NekoBox 导入链接：tsubasa://import/v1/<base64url>
//  2. 标准订阅链接（subscribe/subscribe.go）：tsubasa://PASSWORD@host:port?transport=...&obfs=tls&sni=...&look=...&via=...&ip=...#Name
func parseTsubasaURI(raw string) (map[string]any, error) {
	trimmed := strings.TrimSpace(cleanCustomURIText(raw))
	if strings.HasPrefix(strings.ToLower(trimmed), "tsubasa://import/v1/") {
		return parseTsubasaImportV1URI(trimmed)
	}
	return parseTsubasaStandardURI(trimmed)
}

func parseTsubasaImportV1URI(trimmed string) (map[string]any, error) {
	prefixLen := len("tsubasa://import/v1/")
	encoded := strings.TrimSpace(trimmed[prefixLen:])
	if idx := strings.IndexAny(encoded, "?#"); idx >= 0 {
		encoded = encoded[:idx]
	}
	rawJSON, err := decodeBase64Flexible(encoded)
	if err != nil {
		return nil, fmt.Errorf("invalid tsubasa import/v1 base64: %w", err)
	}
	var payload map[string]any
	if err := json.Unmarshal(rawJSON, &payload); err != nil {
		return nil, fmt.Errorf("invalid tsubasa import/v1 JSON: %w", err)
	}

	servers := proxyStringSliceField(payload, "servers")
	if len(servers) == 0 {
		// 兼容单 server + port 写法
		if s := proxyStringField(payload, "server"); s != "" {
			if p := proxyIntField(payload, "port"); p > 0 {
				servers = []string{net.JoinHostPort(s, strconv.Itoa(p))}
			}
		}
	}
	if len(servers) == 0 {
		return nil, errors.New("tsubasa import/v1 missing servers")
	}
	host, port, inlineRange, err := parseTsubasaEndpoint(servers[0])
	if err != nil {
		return nil, fmt.Errorf("tsubasa import/v1 invalid server %q: %w", servers[0], err)
	}

	extraMap := map[string]any{}
	switch rawExtra := payload["extra"].(type) {
	case map[string]any:
		extraMap = rawExtra
	case string:
		if strings.TrimSpace(rawExtra) != "" {
			_ = json.Unmarshal([]byte(rawExtra), &extraMap)
		}
	}

	lookupStr := func(keys ...string) string {
		for _, k := range keys {
			if v := proxyStringField(payload, k); v != "" {
				return v
			}
			if v := proxyStringField(extraMap, k); v != "" {
				return v
			}
		}
		return ""
	}
	lookupInt := func(keys ...string) int {
		if n := proxyIntFieldAny(payload, keys...); n > 0 {
			return n
		}
		return proxyIntFieldAny(extraMap, keys...)
	}

	name := strings.TrimSpace(proxyStringField(payload, "name"))
	if name == "" {
		name = net.JoinHostPort(host, strconv.Itoa(port))
	}

	proxy := map[string]any{
		"name":   name,
		"type":   "tsubasa",
		"server": host,
		"port":   port,
		"udp":    true,
	}
	if pw := proxyStringField(payload, "password"); pw != "" {
		proxy["password"] = pw
	}
	if len(servers) > 1 {
		list := make([]any, 0, len(servers))
		for _, s := range servers {
			list = append(list, s)
		}
		proxy["servers"] = list
	}
	if fecVal, ok := proxyBoolField(payload, "fec"); ok {
		proxy["fec"] = fecVal
	}
	if obfsVal, ok := proxyBoolField(payload, "obfs"); ok {
		proxy["obfs"] = obfsVal
	} else if obfsStr := strings.ToLower(proxyStringField(payload, "obfs")); obfsStr != "" && obfsStr != "none" {
		proxy["obfs"] = true
		proxy["obfs-prefix"] = obfsStr
	}
	if obfsPrefix := strings.ToLower(lookupStr("obfsPrefix", "obfs-prefix")); obfsPrefix != "" && obfsPrefix != "none" {
		proxy["obfs-prefix"] = obfsPrefix
	}
	if paths := lookupInt("paths"); paths > 0 {
		proxy["paths"] = paths
	}
	rawRange := firstNonEmpty(lookupStr("portRange", "port-range"), inlineRange)
	if normRange, _, ok := normalizeTsubasaPortRange(rawRange); ok {
		proxy["port-range"] = normRange
	}
	if hop := lookupInt("portHopSeconds", "port-hop", "port-hop-seconds", "portHop"); hop > 0 {
		proxy["port-hop"] = hop
	}
	if transport := strings.ToLower(lookupStr("transport")); transport != "" && transport != "udp" {
		proxy["transport"] = transport
	}
	if sni := lookupStr("sni"); sni != "" {
		proxy["sni"] = sni
	}
	if look := strings.ToLower(lookupStr("look")); look != "" {
		proxy["look"] = look
	}
	if via := lookupStr("via"); via != "" {
		proxy["via"] = via
	}
	if ip := lookupStr("ip"); ip != "" {
		proxy["ip"] = ip
	}
	return proxy, nil
}

func parseTsubasaStandardURI(trimmed string) (map[string]any, error) {
	password, hostPort, rawQuery, fragment, err := parseLenientSchemeURL(trimmed, "tsubasa")
	if err != nil {
		return nil, fmt.Errorf("invalid tsubasa URI: %w", err)
	}
	host, port, inlineRange, err := parseTsubasaEndpoint(hostPort)
	if err != nil {
		return nil, fmt.Errorf("tsubasa URI %w", err)
	}

	q := parseLenientQuery(rawQuery)
	if password == "" {
		password = q.Get("password")
	}

	transport := strings.ToLower(strings.TrimSpace(q.Get("transport")))
	if transport == "" {
		transport = "udp"
	}
	switch transport {
	case "udp", "tcp", "faketcp", "faketcp-auto":
	default:
		return nil, fmt.Errorf("tsubasa: bad transport %q", transport)
	}

	via := q.Get("via")
	if via != "" && transport == "tcp" {
		return nil, errors.New("tsubasa: via is not supported over transport=tcp")
	}

	obfsRaw := strings.ToLower(strings.TrimSpace(q.Get("obfs")))
	obfs := false
	obfsPrefix := ""
	switch obfsRaw {
	case "", "none", "0", "false", "no", "off":
		obfs = false
	case "tls", "1", "true", "yes", "on":
		obfs = true
		obfsPrefix = "tls"
	default:
		return nil, fmt.Errorf("tsubasa: bad obfs %q", obfsRaw)
	}
	if explicitPrefix := strings.ToLower(strings.TrimSpace(firstNonEmpty(q.Get("obfs-prefix"), q.Get("obfsPrefix")))); explicitPrefix != "" && explicitPrefix != "none" {
		obfs = true
		obfsPrefix = explicitPrefix
	}

	sni := q.Get("sni")
	look := strings.ToLower(strings.TrimSpace(q.Get("look")))
	switch look {
	case "":
	case "quic", "tls":
		allowed := map[string][]string{
			"quic": {"udp", "faketcp-auto"},
			"tls":  {"tcp", "faketcp"},
		}[look]
		switch {
		case sni == "":
			return nil, fmt.Errorf("tsubasa: look=%s requires sni", look)
		case !slices.Contains(allowed, transport):
			return nil, fmt.Errorf("tsubasa: look=%s requires transport in %v, got %q", look, allowed, transport)
		case obfs:
			return nil, fmt.Errorf("tsubasa: look=%s cannot be combined with obfs", look)
		}
	default:
		return nil, fmt.Errorf("tsubasa: bad look %q", look)
	}

	name := strings.TrimSpace(fragment)
	if name == "" {
		name = net.JoinHostPort(host, strconv.Itoa(port))
	}

	proxy := map[string]any{
		"name":   name,
		"type":   "tsubasa",
		"server": host,
		"port":   port,
		"udp":    true,
	}
	if password != "" {
		proxy["password"] = password
	}
	if transport != "udp" {
		proxy["transport"] = transport
	}
	if obfs {
		proxy["obfs"] = true
		proxy["obfs-prefix"] = obfsPrefix
	}
	if sni != "" {
		proxy["sni"] = sni
	}
	if look != "" {
		proxy["look"] = look
	}
	if via != "" {
		proxy["via"] = via
	}
	if ip := strings.TrimSpace(q.Get("ip")); ip != "" {
		proxy["ip"] = ip
	}
	rawRange := strings.TrimSpace(firstNonEmpty(q.Get("port-range"), q.Get("portRange"), inlineRange))
	if normRange, _, ok := normalizeTsubasaPortRange(rawRange); ok {
		proxy["port-range"] = normRange
	}
	if hopStr := strings.TrimSpace(firstNonEmpty(q.Get("port-hop"), q.Get("port-hop-seconds"), q.Get("portHopSeconds"))); hopStr != "" {
		if hop, err := strconv.Atoi(strings.TrimSuffix(hopStr, "s")); err == nil && hop > 0 {
			proxy["port-hop"] = hop
		}
	}
	if fecRaw := q.Get("fec"); fecRaw != "" {
		if fecVal, ok := parseCustomBool(fecRaw); ok {
			proxy["fec"] = fecVal
		}
	}
	if pathsStr := strings.TrimSpace(q.Get("paths")); pathsStr != "" {
		if paths, err := strconv.Atoi(pathsStr); err == nil && paths > 0 {
			proxy["paths"] = paths
		}
	}

	return proxy, nil
}

// encodeTsubasaURI 将 Clash 风格的 tsubasa 节点编码为 tsubasa:// 分享链接。
// 无标准 URI 专属参数（transport!=udp/sni/look/via/ip）时默认导出为 NekoBox 可直接识别的 tsubasa://import/v1/<base64url>；
// 含标准 URI 专属参数时导出为与 tsubasa/subscribe.Node.URI() 一致的标准 URI。
func encodeTsubasaURI(proxy map[string]any) (string, error) {
	return encodeTsubasaURIWithMode(proxy, false)
}

// 订阅预检查和 URI 编码必须用同一套规则解析 servers 和跳跃端口。
func tsubasaEndpointFields(proxy map[string]any) (server string, port int, portRange string, servers []string) {
	server = proxyStringField(proxy, "server")
	port = proxyIntField(proxy, "port")
	rawPortRange := firstNonEmpty(proxyStringField(proxy, "port-range"), proxyStringField(proxy, "portRange"))
	portRange, rangeStartPort, hasValidRange := normalizeTsubasaPortRange(rawPortRange)
	servers = proxyStringSliceField(proxy, "servers")

	if (server == "" || port <= 0) && len(servers) > 0 {
		if h, p, inlineRange, err := parseTsubasaEndpoint(servers[0]); err == nil {
			if server == "" {
				server = h
			}
			if port <= 0 {
				port = p
			}
			if !hasValidRange && inlineRange != "" {
				portRange, rangeStartPort, hasValidRange = normalizeTsubasaPortRange(inlineRange)
			}
		}
	}
	if port <= 0 && hasValidRange {
		port = rangeStartPort
	}
	return server, port, portRange, servers
}

// 补齐 NekoBox 格式节点在 Clash 订阅中需要的字段，保留多地址和端口范围。
func completeTsubasaEndpoint(proxy map[string]any) bool {
	if !strings.EqualFold(proxyStringField(proxy, "type"), "tsubasa") {
		return false
	}
	server, port, portRange, _ := tsubasaEndpointFields(proxy)
	if server == "" || port <= 0 || port > 65535 {
		return false
	}
	changed := false
	if proxyStringField(proxy, "server") == "" || proxyIntField(proxy, "port") <= 0 {
		proxy["server"], proxy["port"] = server, port
		changed = true
	}
	if portRange != "" && proxyStringField(proxy, "port-range") == "" {
		proxy["port-range"] = portRange
		changed = true
	}
	return changed
}

// NekoBox 只识别 import/v1，额外引擎参数一并写入 JSON。
func encodeTsubasaURIWithMode(proxy map[string]any, forceImportV1 bool) (string, error) {
	server, port, portRange, servers := tsubasaEndpointFields(proxy)
	if server == "" || port <= 0 {
		return "", errors.New("tsubasa proxy missing server or port")
	}

	hostPort := net.JoinHostPort(server, strconv.Itoa(port))
	name := proxyStringField(proxy, "name")
	if name == "" {
		name = hostPort
	}
	password := proxyStringField(proxy, "password")
	transport := strings.ToLower(proxyStringField(proxy, "transport"))
	sni := proxyStringField(proxy, "sni")
	look := strings.ToLower(proxyStringField(proxy, "look"))
	via := proxyStringField(proxy, "via")
	ip := proxyStringField(proxy, "ip")
	portHopSeconds := proxyIntFieldAny(proxy, "port-hop", "port-hop-seconds", "portHopSeconds", "portHop")
	paths := proxyIntField(proxy, "paths")
	fecVal, hasFEC := proxyBoolField(proxy, "fec")
	obfsVal, hasObfsBool := proxyBoolField(proxy, "obfs")
	obfsPrefix := strings.ToLower(firstNonEmpty(proxyStringField(proxy, "obfs-prefix"), proxyStringField(proxy, "obfsPrefix")))
	if !hasObfsBool {
		if obfsStr := strings.ToLower(proxyStringField(proxy, "obfs")); obfsStr != "" && obfsStr != "none" {
			obfsVal = true
			hasObfsBool = true
			if obfsPrefix == "" {
				obfsPrefix = obfsStr
			}
		}
	}

	hasStandardOnlyFields := (transport != "" && transport != "udp") || sni != "" || look != "" || via != "" || ip != ""

	if forceImportV1 || !hasStandardOnlyFields {
		if len(servers) == 0 {
			servers = []string{hostPort}
		}
		payload := tsubasaImportV1Payload{
			V:              1,
			Name:           name,
			Servers:        servers,
			Password:       password,
			Paths:          paths,
			PortRange:      portRange,
			PortHopSeconds: portHopSeconds,
		}
		if hasFEC {
			payload.FEC = &fecVal
		}
		if hasObfsBool {
			payload.Obfs = &obfsVal
		}
		if obfsPrefix != "" && obfsPrefix != "none" {
			payload.ObfsPrefix = obfsPrefix
		}
		if transport != "" && transport != "udp" {
			payload.Transport = transport
		}
		if sni != "" {
			payload.SNI = sni
		}
		if look != "" {
			payload.Look = look
		}
		if via != "" {
			payload.Via = via
		}
		if ip != "" {
			payload.IP = ip
		}
		raw, err := json.Marshal(payload)
		if err != nil {
			return "", err
		}
		return "tsubasa://import/v1/" + base64.RawURLEncoding.EncodeToString(raw), nil
	}

	u := url.URL{
		Scheme:   "tsubasa",
		Host:     hostPort,
		Fragment: name,
	}
	if password != "" {
		u.User = url.User(password)
	}
	q := url.Values{}
	if transport != "" && transport != "udp" {
		q.Set("transport", transport)
	}
	if obfsVal {
		p := obfsPrefix
		if p == "" {
			p = "tls"
		}
		q.Set("obfs", p)
	}
	if sni != "" {
		q.Set("sni", sni)
	}
	if look != "" {
		q.Set("look", look)
	}
	if via != "" {
		q.Set("via", via)
	}
	if ip != "" {
		q.Set("ip", ip)
	}
	if portRange != "" {
		q.Set("port-range", portRange)
	}
	if portHopSeconds > 0 {
		q.Set("port-hop-seconds", strconv.Itoa(portHopSeconds))
	}
	if hasFEC {
		if fecVal {
			q.Set("fec", "1")
		} else {
			q.Set("fec", "0")
		}
	}
	if paths > 0 {
		q.Set("paths", strconv.Itoa(paths))
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// encodeCustomProxyURI 编码自定义扩展协议（cns / tsubasa）为 URI。
// 非扩展协议返回 ("", false, nil)。
func encodeCustomProxyURI(proxy map[string]any) (string, bool, error) {
	return encodeCustomProxyURIMode(proxy, false)
}

func encodeCustomProxyURIMode(proxy map[string]any, preferTsubasaImportV1 bool) (string, bool, error) {
	switch strings.ToLower(proxyStringField(proxy, "type")) {
	case "cns":
		uri, err := encodeCNSURI(proxy)
		return uri, true, err
	case "tsubasa":
		uri, err := encodeTsubasaURIWithMode(proxy, preferTsubasaImportV1)
		return uri, true, err
	default:
		return "", false, nil
	}
}

func hasCustomProtocolURILine(text string) bool {
	for _, line := range normalizeSubscriptionLines(text) {
		if isCustomProtocolURI(line) {
			return true
		}
	}
	return false
}

// decodeSubscriptionTextIfBase64 若文本为 base64 编码的 URI 列表（含 cns:// 或 tsubasa://），返回解码文本。
func decodeSubscriptionTextIfBase64(text string) (string, bool) {
	trimmed := strings.TrimSpace(cleanCustomURIText(text))
	if trimmed == "" || strings.Contains(trimmed, "://") {
		return text, false
	}
	dec, err := decodeBase64Flexible(trimmed)
	if err != nil {
		return text, false
	}
	decoded := string(dec)
	if hasCustomProtocolURILine(decoded) {
		return decoded, true
	}
	return text, false
}

// parseSubscriptionURIs 解析明文或 base64 订阅文本，在 proxyparser.ParseSubscription 基础上扩展支持 cns:// 与 tsubasa://。
func parseSubscriptionURIs(content string) ([]map[string]any, error) {
	text := strings.TrimSpace(cleanCustomURIText(content))
	if text == "" {
		return nil, errors.New("empty subscription content")
	}

	if decoded, ok := decodeSubscriptionTextIfBase64(text); ok {
		text = decoded
	}

	if !hasCustomProtocolURILine(text) {
		return proxyparser.ParseSubscription(content)
	}

	var result []map[string]any
	var firstErr error
	for _, line := range normalizeSubscriptionLines(text) {
		var (
			node map[string]any
			err  error
		)
		if isCNSURI(line) {
			node, err = parseCNSURI(line)
		} else if isTsubasaURI(line) {
			node, err = parseTsubasaURI(line)
		} else {
			node, err = proxyparser.Parse(line)
		}
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if node != nil {
			result = append(result, node)
		}
	}
	if len(result) == 0 {
		if firstErr != nil {
			return nil, firstErr
		}
		return nil, errors.New("no valid proxy nodes found")
	}
	return result, nil
}

// preprocessSubscription 统一封装订阅预处理，扩展支持包含 cns:// 或 tsubasa:// 的明文/base64 订阅。
func preprocessSubscription(body []byte) ([]map[string]any, proxyparser.ContentKind, []byte, error) {
	rawText := strings.TrimSpace(cleanCustomURIText(string(body)))
	if decoded, ok := decodeSubscriptionTextIfBase64(rawText); ok {
		proxies, err := parseSubscriptionURIs(decoded)
		if err == nil && len(proxies) > 0 {
			return proxies, proxyparser.ContentURIList, []byte(decoded), nil
		}
	}
	if hasCustomProtocolURILine(rawText) {
		proxies, err := parseSubscriptionURIs(rawText)
		if err == nil && len(proxies) > 0 {
			return proxies, proxyparser.ContentURIList, []byte(rawText), nil
		}
	}
	return proxyparser.Preprocess(body)
}

// produceURISubscriptionWithCustomProtocols 在 uri / v2ray 输出模式下合并 cns / tsubasa 与其他协议节点。
func produceURISubscriptionWithCustomProtocols(proxies []substore.Proxy, clientType string, opts *substore.ProduceOptions) (string, bool, error) {
	return produceURISubscriptionWithCustomProtocolsMode(proxies, clientType, opts, false)
}

func produceURISubscriptionWithCustomProtocolsMode(proxies []substore.Proxy, clientType string, opts *substore.ProduceOptions, preferTsubasaImportV1 bool) (string, bool, error) {
	lowerType := strings.ToLower(strings.TrimSpace(clientType))
	if lowerType != "uri" && lowerType != "v2ray" {
		return "", false, nil
	}

	hasCustom := false
	for _, p := range proxies {
		t := strings.ToLower(proxyStringField(map[string]any(p), "type"))
		if t == "cns" || t == "tsubasa" {
			hasCustom = true
			break
		}
	}
	if !hasCustom {
		return "", false, nil
	}

	uriProducer, err := substore.GetDefaultFactory().GetProducer("uri")
	if err != nil {
		return "", true, err
	}

	lines := make([]string, 0, len(proxies))
	for _, p := range proxies {
		if encoded, ok, cerr := encodeCustomProxyURIMode(map[string]any(p), preferTsubasaImportV1); ok {
			if cerr == nil && encoded != "" {
				lines = append(lines, encoded)
			}
			continue
		}
		out, perr := uriProducer.Produce([]substore.Proxy{p}, "", opts)
		if perr != nil {
			continue
		}
		if s, ok := out.(string); ok {
			for _, line := range strings.Split(s, "\n") {
				if trimmed := strings.TrimSpace(line); trimmed != "" {
					lines = append(lines, trimmed)
				}
			}
		}
	}

	joined := strings.Join(lines, "\n")
	if lowerType == "v2ray" {
		return base64.StdEncoding.EncodeToString([]byte(joined)), true, nil
	}
	return joined, true, nil
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func proxyStringField(m map[string]any, key string) string {
	v, ok := m[key]
	if !ok || v == nil {
		return ""
	}
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x)
	default:
		return strings.TrimSpace(fmt.Sprintf("%v", x))
	}
}

func proxyIntField(m map[string]any, key string) int {
	v, ok := m[key]
	if !ok || v == nil {
		return 0
	}
	switch x := v.(type) {
	case int:
		return x
	case int32:
		return int(x)
	case int64:
		return int(x)
	case uint:
		return int(x)
	case uint32:
		return int(x)
	case uint64:
		return int(x)
	case float32:
		return int(x)
	case float64:
		return int(x)
	case json.Number:
		n, _ := x.Int64()
		return int(n)
	case string:
		n, _ := strconv.Atoi(strings.TrimSuffix(strings.TrimSpace(x), "s"))
		return n
	default:
		return 0
	}
}

func proxyIntFieldAny(m map[string]any, keys ...string) int {
	for _, key := range keys {
		if n := proxyIntField(m, key); n > 0 {
			return n
		}
	}
	return 0
}

func proxyBoolField(m map[string]any, key string) (bool, bool) {
	v, ok := m[key]
	if !ok || v == nil {
		return false, false
	}
	switch x := v.(type) {
	case bool:
		return x, true
	case int:
		return x != 0, true
	case int64:
		return x != 0, true
	case float64:
		return x != 0, true
	case string:
		return parseCustomBool(x)
	default:
		return false, false
	}
}

func proxyStringMapField(m map[string]any, key string) map[string]string {
	v, ok := m[key]
	if !ok || v == nil {
		return nil
	}
	out := map[string]string{}
	switch typed := v.(type) {
	case map[string]string:
		for k, val := range typed {
			if strings.TrimSpace(k) != "" {
				out[k] = val
			}
		}
	case map[string]any:
		for k, val := range typed {
			if strings.TrimSpace(k) != "" && val != nil {
				out[k] = fmt.Sprintf("%v", val)
			}
		}
	}
	return out
}

func proxyStringSliceField(m map[string]any, key string) []string {
	v, ok := m[key]
	if !ok || v == nil {
		return nil
	}
	switch typed := v.(type) {
	case []string:
		return typed
	case []any:
		out := make([]string, 0, len(typed))
		for _, item := range typed {
			if s := strings.TrimSpace(fmt.Sprintf("%v", item)); s != "" {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}
