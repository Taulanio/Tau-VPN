package main

// У5: сервер сменил адрес — узнать новый по имени (DOMAIN) и переписать конфиг. Общая часть для всех ОС;
// соединение мимо других VPN — ifaceDialer из dial_<ос>.go.

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// dohA — A-записи имени у одного DoH-провайдера (JSON API), адрес провайдера — по IP, сертификат проверяется.
func dohA(cl *http.Client, endpoint, name string) ([]string, error) {
	req, _ := http.NewRequest("GET", endpoint+"?name="+name+"&type=A", nil)
	req.Header.Set("Accept", "application/dns-json")
	resp, err := cl.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var r struct {
		Status int `json:"Status"`
		Answer []struct {
			Type int    `json:"type"`
			Data string `json:"data"`
		} `json:"Answer"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&r); err != nil {
		return nil, err
	}
	if r.Status != 0 {
		return nil, fmt.Errorf("DNS status %d", r.Status)
	}
	var out []string
	for _, a := range r.Answer {
		if ip, err := netip.ParseAddr(a.Data); a.Type == 1 && err == nil && ip.Is4() && ip.IsGlobalUnicast() && !ip.IsPrivate() {
			out = append(out, ip.String())
		}
	}
	return out, nil
}

// resolveServer — У5 для сервера id: его оба канала мертвы 3 минуты при живой сети. Имя — DOMAIN, текущий адрес —
// IPV4 из secrets/servers/<id>/server.env. Новый адрес принимается, только если его назвало большинство ответивших
// DoH-провайдеров и он отвечает на TCP 443. Тогда строки `server: <старый>` в config.yaml и IPV4 в server.env
// меняются (с копиями *.bak-<время>), и mihomo перечитывает конфиг.
func (a *agent) resolveServer(id string) {
	envPath := filepath.Join(a.secrets, "servers", id, "server.env")
	name, cur := configValueEnv(envPath, "DOMAIN"), configValueEnv(envPath, "IPV4")
	a.mu.Lock()
	idx, up := a.wifiIndex, a.wifiUp
	a.mu.Unlock()
	if name == "" || cur == "" || !up || idx == 0 {
		a.event("У5 %s: нет имени сервера, текущего адреса (%s) или сети — пропускаю", id, envPath)
		return
	}
	d := ifaceDialer(idx)
	cl := &http.Client{Timeout: 8 * time.Second, Transport: &http.Transport{Proxy: nil, DialContext: d.DialContext}}
	votes, answered := map[string]int{}, 0
	for _, ep := range []string{"https://1.1.1.1/dns-query", "https://8.8.8.8/resolve", "https://9.9.9.9:5053/dns-query"} {
		ips, err := dohA(cl, ep, name)
		if err != nil {
			continue
		}
		answered++
		for _, ip := range ips {
			votes[ip]++
		}
	}
	best, n := "", 0
	for ip, v := range votes {
		if v > n {
			best, n = ip, v
		}
	}
	switch {
	case answered == 0:
		a.event("У5 %s: ни один DoH-провайдер не ответил — сеть без интернета? Адрес не меняю", id)
		return
	case best == "" || n*2 <= answered && answered > 1:
		a.event("У5 %s: провайдеры DNS не сошлись (%d ответили) — адрес не меняю", id, answered)
		return
	case best == cur:
		a.event("У5 %s: имя %s указывает на тот же адрес — сервер недоступен, но не переезжал", id, name)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(best, "443"))
	if err != nil {
		a.event("У5 %s: имя %s указывает на новый адрес, но он не отвечает на 443 — не переключаю", id, name)
		return
	}
	c.Close()
	stamp := time.Now().Format("20060102-150405")
	if err := replaceLines(a.cfgFile, "server:", cur, best, stamp); err != nil {
		a.event("У5 %s: не удалось изменить config.yaml: %v", id, err)
		return
	}
	if err := replaceLines(envPath, "IPV4=", cur, best, stamp); err != nil {
		a.event("У5 %s: config.yaml изменён, но server.env — нет: %v", id, err)
	}
	a.reload("У5 " + id + ": сервер сменил адрес (по имени " + name + "), конфиг переписан, копии *.bak-" + stamp)
	if runtime.GOOS == "windows" {
		// Замок брандмауэра tunnel-mihomo (тип server) помнит адреса на момент apply: к новому адресу mihomo не пустит.
		a.event("У5 %s: если включён замок tunnel-mihomo — выполните: pwsh -NoProfile -File client\\apps.ps1 apply (иначе связи не будет)", id)
	}
}

func configValueEnv(p, key string) string {
	b, err := os.ReadFile(p)
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n") {
		if strings.HasPrefix(line, key+"=") {
			return strings.Trim(strings.TrimSpace(strings.TrimPrefix(line, key+"=")), `"'`)
		}
	}
	return ""
}

// replaceLines — в строках вида `<отступ><key><пробелы><old>[ # комментарий]` заменить old на new (точное
// совпадение значения: 203.0.113.1 не задевает 203.0.113.10). Копия — p.bak-<stamp>, запись — через .tmp.
func replaceLines(p, key, old, new, stamp string) error {
	b, err := os.ReadFile(p)
	if err != nil {
		return err
	}
	lines := strings.Split(string(b), "\n")
	n := 0
	for i, line := range lines {
		body := strings.TrimRight(line, "\r")
		cr := line[len(body):]
		t := strings.TrimLeft(body, " ")
		if !strings.HasPrefix(t, key) {
			continue
		}
		rest := strings.TrimPrefix(t, key)
		v := strings.TrimLeft(rest, " ")
		sep := rest[:len(rest)-len(v)]
		tail := ""
		if j := strings.Index(v, " #"); j >= 0 {
			v, tail = v[:j], v[j:]
		}
		if strings.TrimSpace(v) != old {
			continue
		}
		lines[i] = body[:len(body)-len(t)] + key + sep + new + tail + cr
		n++
	}
	if n == 0 {
		return fmt.Errorf("в %s нет строки с прежним адресом", filepath.Base(p))
	}
	if err := os.WriteFile(p+".bak-"+stamp, b, 0o600); err != nil {
		return err
	}
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, []byte(strings.Join(lines, "\n")), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}
