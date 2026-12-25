package handler

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/MMWOrg/mmwX-plugins/proxyparser"
	"github.com/MMWOrg/mmwX-plugins/proxyparser/substore"
)

func isCNSURI(line string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(line)), "cns://")
}

func isTsubasaURI(line string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(line)), "tsubasa://")
}

func isCustomProtocolURI(line string) bool {
	return isCNSURI(line) || isTsubasaURI(line)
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
	compact := strings.Join(strings.Fields(s), "")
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

// parseCNSURI 解析 cns:// 分享链接，字段对齐 mihomo-Alpha 的 CnsOption：
//
//	cns://[password@]server:port[?key=Meng&flag=httpUDP&udp=1&host=camouflage.example&headers=...]#name
func parseCNSURI(raw string) (map[string]any, error) {
	trimmed := strings.TrimSpace(raw)
	u, err := url.Parse(trimmed)
	if err != nil {
		return nil, fmt.Errorf("invalid cns URI: %w", err)
	}
	if !strings.EqualFold(u.Scheme, "cns") {
		return nil, fmt.Errorf("not a cns:// URI: %q", u.Scheme)
	}
	if u.Host == "" {
		return nil, errors.New("cns URI missing host")
	}
	host, portStr, err := net.SplitHostPort(u.Host)
	if err != nil || host == "" {
		return nil, fmt.Errorf("cns URI server must be host:port: %q", u.Host)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return nil, fmt.Errorf("invalid cns port: %q", portStr)
	}

	q := u.Query()
	password := ""
	if u.User != nil {
		password = u.User.Username()
		if suffix, ok := u.User.Password(); ok {
			password += ":" + suffix
		}
	}
	if password == "" {
		password = q.Get("password")
	}

	name := strings.TrimSpace(u.Fragment)
	if name == "" {
		name = u.Host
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
	Paths          int      `json:"paths,omitempty"`
	PortRange      string   `json:"portRange,omitempty"`
	PortHopSeconds int      `json:"portHopSeconds,omitempty"`
}

// parseTsubasaURI 解析 tsubasa 分享链接，同时支持：
//  1. 一键部署导入链接（deploy/install.sh）：tsubasa://import/v1/<base64url>
//  2. 标准订阅链接（subscribe/subscribe.go）：tsubasa://PASSWORD@host:port?transport=...&obfs=tls&sni=...&look=...&via=...&ip=...#Name
func parseTsubasaURI(raw string) (map[string]any, error) {
	trimmed := strings.TrimSpace(raw)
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
	var payload tsubasaImportV1Payload
	if err := json.Unmarshal(rawJSON, &payload); err != nil {
		return nil, fmt.Errorf("invalid tsubasa import/v1 JSON: %w", err)
	}
	if len(payload.Servers) == 0 {
		return nil, errors.New("tsubasa import/v1 missing servers")
	}
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(payload.Servers[0]))
	if err != nil || host == "" {
		return nil, fmt.Errorf("tsubasa import/v1 invalid server %q", payload.Servers[0])
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return nil, fmt.Errorf("tsubasa import/v1 invalid port %q", portStr)
	}

	name := strings.TrimSpace(payload.Name)
	if name == "" {
		name = payload.Servers[0]
	}

	proxy := map[string]any{
		"name":   name,
		"type":   "tsubasa",
		"server": host,
		"port":   port,
	}
	if payload.Password != "" {
		proxy["password"] = payload.Password
	}
	if len(payload.Servers) > 1 {
		servers := make([]any, 0, len(payload.Servers))
		for _, s := range payload.Servers {
			servers = append(servers, s)
		}
		proxy["servers"] = servers
	}
	if payload.FEC != nil {
		proxy["fec"] = *payload.FEC
	}
	if payload.Obfs != nil {
		proxy["obfs"] = *payload.Obfs
	}
	if payload.Paths > 0 {
		proxy["paths"] = payload.Paths
	}
	if pr := strings.TrimSpace(payload.PortRange); pr != "" {
		proxy["port-range"] = pr
	}
	if payload.PortHopSeconds > 0 {
		proxy["port-hop"] = payload.PortHopSeconds
	}
	return proxy, nil
}

func parseTsubasaStandardURI(trimmed string) (map[string]any, error) {
	u, err := url.Parse(trimmed)
	if err != nil {
		return nil, fmt.Errorf("invalid tsubasa URI: %w", err)
	}
	if !strings.EqualFold(u.Scheme, "tsubasa") {
		return nil, fmt.Errorf("not a tsubasa:// URI: %q", u.Scheme)
	}
	if u.Host == "" {
		return nil, errors.New("tsubasa URI missing host")
	}
	host, portStr, err := net.SplitHostPort(u.Host)
	if err != nil || host == "" {
		return nil, fmt.Errorf("tsubasa URI server must be host:port: %q", u.Host)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return nil, fmt.Errorf("invalid tsubasa port: %q", portStr)
	}

	q := u.Query()
	password := ""
	if u.User != nil {
		password = u.User.Username()
		if suffix, ok := u.User.Password(); ok {
			password += ":" + suffix
		}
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

	obfsPrefix := strings.ToLower(strings.TrimSpace(q.Get("obfs")))
	switch obfsPrefix {
	case "", "none", "tls":
	default:
		return nil, fmt.Errorf("tsubasa: bad obfs %q", obfsPrefix)
	}
	obfs := obfsPrefix != "" && obfsPrefix != "none"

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

	name := strings.TrimSpace(u.Fragment)
	if name == "" {
		name = u.Host
	}

	proxy := map[string]any{
		"name":   name,
		"type":   "tsubasa",
		"server": host,
		"port":   port,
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
	if pr := strings.TrimSpace(firstNonEmpty(q.Get("port-range"), q.Get("portRange"))); pr != "" {
		proxy["port-range"] = pr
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
// 含有 NekoBox/v2rayN 一键部署参数（port-range/port-hop/fec/paths/多 servers）且无标准 URI 专属参数时，
// 导出为 tsubasa://import/v1/<base64url>；否则导出为与 tsubasa/subscribe.Node.URI() 一致的标准 URI。
func encodeTsubasaURI(proxy map[string]any) (string, error) {
	server := proxyStringField(proxy, "server")
	port := proxyIntField(proxy, "port")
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
	portRange := firstNonEmpty(proxyStringField(proxy, "port-range"), proxyStringField(proxy, "portRange"))
	portHopSeconds := proxyIntFieldAny(proxy, "port-hop", "port-hop-seconds", "portHopSeconds", "portHop")
	paths := proxyIntField(proxy, "paths")
	fecVal, hasFEC := proxyBoolField(proxy, "fec")
	obfsVal, hasObfsBool := proxyBoolField(proxy, "obfs")
	obfsPrefix := strings.ToLower(proxyStringField(proxy, "obfs-prefix"))
	if !hasObfsBool {
		if obfsStr := strings.ToLower(proxyStringField(proxy, "obfs")); obfsStr != "" && obfsStr != "none" {
			obfsVal = true
			hasObfsBool = true
			if obfsPrefix == "" {
				obfsPrefix = obfsStr
			}
		}
	}
	servers := proxyStringSliceField(proxy, "servers")

	hasImportV1Fields := portRange != "" || portHopSeconds > 0 || hasFEC || paths > 0 || len(servers) > 1
	hasStandardOnlyFields := (transport != "" && transport != "udp") || sni != "" || look != "" || via != "" || ip != ""

	if hasImportV1Fields && !hasStandardOnlyFields {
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
	switch strings.ToLower(proxyStringField(proxy, "type")) {
	case "cns":
		uri, err := encodeCNSURI(proxy)
		return uri, true, err
	case "tsubasa":
		uri, err := encodeTsubasaURI(proxy)
		return uri, true, err
	default:
		return "", false, nil
	}
}

func hasCustomProtocolURILine(text string) bool {
	for _, line := range strings.FieldsFunc(text, func(r rune) bool { return r == '\n' || r == '\r' }) {
		if isCustomProtocolURI(line) {
			return true
		}
	}
	return false
}

// decodeSubscriptionTextIfBase64 若文本为 base64 编码的 URI 列表（含 cns:// 或 tsubasa://），返回解码文本。
func decodeSubscriptionTextIfBase64(text string) (string, bool) {
	trimmed := strings.TrimSpace(text)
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
	text := strings.TrimSpace(content)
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
	for _, rawLine := range strings.FieldsFunc(text, func(r rune) bool { return r == '\n' || r == '\r' }) {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") || strings.HasPrefix(line, "[") {
			continue
		}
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
	rawText := strings.TrimSpace(string(body))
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
		if encoded, ok, cerr := encodeCustomProxyURI(map[string]any(p)); ok {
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
	case int64:
		return int(x)
	case float64:
		return int(x)
	case string:
		n, _ := strconv.Atoi(strings.TrimSpace(x))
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
