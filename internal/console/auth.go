package console

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// 会话：登录后下发一枚自签 JWT。
//
//   - 页面用 HttpOnly Cookie（同源 fetch 自动带上，JS 拿不到，XSS 也偷不走）；
//   - 脚本/CI 用 Authorization: Bearer <token>，登录接口会同时把 token 返回；
//   - 两种凭证校验同一套签名，密码变了旧凭证自然失效（密钥由密码派生）。

const (
	sessionCookie = "lscan_session"
	sessionTTL    = 7 * 24 * time.Hour
)

type claims struct {
	Subject  string `json:"sub"`
	IssuedAt int64  `json:"iat"`
	Expires  int64  `json:"exp"`
}

type loginReq struct {
	Password string `json:"password"`
}

type loginResp struct {
	OK      bool   `json:"ok"`
	Token   string `json:"token,omitempty"`
	Expires int64  `json:"expires,omitempty"`
	Message string `json:"message,omitempty"`
}

func b64url(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func (s *Server) signJWT(userID string, ttl time.Duration) (string, int64) {
	exp := time.Now().Add(ttl).Unix()
	payload, _ := json.Marshal(claims{Subject: userID, IssuedAt: time.Now().Unix(), Expires: exp})
	header := `{"alg":"HS256","typ":"JWT"}`
	signing := b64url([]byte(header)) + "." + b64url(payload)
	mac := hmac.New(sha256.New, s.jwtKey)
	mac.Write([]byte(signing))
	return signing + "." + b64url(mac.Sum(nil)), exp
}

func (s *Server) verifyJWT(token string) (*claims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("会话格式错误")
	}
	signing := parts[0] + "." + parts[1]
	mac := hmac.New(sha256.New, s.jwtKey)
	mac.Write([]byte(signing))
	want := b64url(mac.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(want), []byte(parts[2])) != 1 {
		return nil, fmt.Errorf("会话签名校验失败")
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, err
	}
	var c claims
	if err := json.Unmarshal(raw, &c); err != nil {
		return nil, err
	}
	if c.Expires < time.Now().Unix() {
		return nil, fmt.Errorf("会话已过期，请重新登录")
	}
	return &c, nil
}

// requestToken 取出本次请求携带的 token（Cookie 优先，其次 Bearer）。
func requestToken(r *http.Request) string {
	if c, err := r.Cookie(sessionCookie); err == nil && c.Value != "" {
		return c.Value
	}
	if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
		return strings.TrimSpace(strings.TrimPrefix(h, "Bearer "))
	}
	return ""
}

func tokenFingerprint(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// revokeToken 把 token 记入登出名单（直到它自然过期）。
func (s *Server) revokeToken(token string) {
	if token == "" {
		return
	}
	c, err := s.verifyJWT(token)
	if err != nil {
		return
	}
	s.revokedMu.Lock()
	defer s.revokedMu.Unlock()
	now := time.Now().Unix()
	for k, exp := range s.revoked {
		if exp < now {
			delete(s.revoked, k)
		}
	}
	s.revoked[tokenFingerprint(token)] = c.Expires
}

// isRevoked 判断 token 是否已登出。
func (s *Server) isRevoked(token string) bool {
	s.revokedMu.Lock()
	defer s.revokedMu.Unlock()
	_, ok := s.revoked[tokenFingerprint(token)]
	return ok
}

// authed 判断请求是否带有效会话（Cookie 或 Bearer 任一即可）
func (s *Server) authed(r *http.Request) bool {
	if c, err := r.Cookie(sessionCookie); err == nil && c.Value != "" {
		if !s.isRevoked(c.Value) {
			if _, err := s.verifyJWT(c.Value); err == nil {
				return true
			}
		}
	}
	h := r.Header.Get("Authorization")
	if strings.HasPrefix(h, "Bearer ") {
		tok := strings.TrimSpace(strings.TrimPrefix(h, "Bearer "))
		if !s.isRevoked(tok) {
			if _, err := s.verifyJWT(tok); err == nil {
				return true
			}
		}
	}
	return false
}

// authMiddleware 保护 /api/*：登录与探活放行，其余要求会话。
//
// 另外对所有改状态的请求做一次同源校验：Cookie 是 SameSite=Strict 的，
// 跨站请求本来就带不上；这一层是纵深（也覆盖将来有人把 SameSite 改宽的情况）。
// 非浏览器客户端（curl / CI）通常不带 Origin，照常放行。
func (s *Server) authMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		if !strings.HasPrefix(p, "/api/") && p != "/api" {
			next.ServeHTTP(w, r)
			return
		}
		if !sameOrigin(r) {
			s.log.Warning("拒绝跨站请求：%s %s（Origin=%q, Site=%q）",
				r.Method, p, r.Header.Get("Origin"), r.Header.Get("Sec-Fetch-Site"))
			writeErr(w, http.StatusForbidden, "拒绝跨站请求")
			return
		}
		if p == "/api/login" || p == "/api/health" || p == "/api/logout" || p == "/api/session" {
			next.ServeHTTP(w, r)
			return
		}
		if !s.authed(r) {
			writeErr(w, http.StatusUnauthorized, "未登录或会话已失效")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "仅支持 POST")
		return
	}
	// 先看退避：撞库时连密码比对都不该跑，更不该给"密码错/对"的区分信号
	ip := clientIP(r)
	key := clientKey(ip) // 按子网记账，见 loginguard.go
	if wait, blocked := s.guard.blocked(key); blocked {
		s.log.Warning("控制台登录被限速：%s 仍在退避期内（剩余 %s）", ip, wait.Round(time.Second))
		writeLoginBlocked(w, wait)
		return
	}
	var req loginReq
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "无效的 JSON")
		return
	}
	if subtle.ConstantTimeCompare([]byte(req.Password), []byte(s.pass)) != 1 {
		// 失败计数：达到阈值后按 30s→1min→2min… 退避，封顶 10min
		if blockedNow, backoff := s.guard.fail(key); blockedNow {
			s.log.Warning("控制台登录失败（来自 %s）：连续失败过多，已锁定 %s", ip, backoff.Round(time.Second))
			writeLoginBlocked(w, backoff)
			return
		}
		s.log.Warning("控制台登录失败：密码错误（来自 %s）", ip)
		writeErr(w, http.StatusUnauthorized, "密码错误")
		return
	}
	s.guard.reset(key)
	token, exp := s.signJWT("admin", sessionTTL)
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookie,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		Expires:  time.Unix(exp, 0),
	})
	writeJSON(w, http.StatusOK, loginResp{OK: true, Token: token, Expires: exp, Message: "登录成功"})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	// 登出要把当前 token 记入名单：否则 Bearer token 还能继续用到 7 天后。
	s.revokeToken(requestToken(r))
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookie,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// sameOrigin 校验改状态请求的来源。
//
// 规则：
//   - 只读方法（GET/HEAD/OPTIONS）不校验；
//   - 带 Origin 时必须与 Host 同源；
//   - 带 Sec-Fetch-Site 时不允许 cross-site / same-site（同站不同源也算跨源）。
//
// 不带 Origin / Sec-Fetch-Site 的请求（curl、脚本、旧浏览器）放行：它们本来也
// 不在 CSRF 的威胁模型里。
func sameOrigin(r *http.Request) bool {
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	}
	if site := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))); site != "" {
		if site == "cross-site" || site == "same-site" {
			return false
		}
	}
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" {
		return false
	}
	return strings.EqualFold(u.Host, r.Host)
}
