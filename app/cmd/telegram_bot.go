package cmd

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/apernet/hysteria/core/v2/server"
	"go.uber.org/zap"
	"rsc.io/qr"
)

// BotClient represents a registered VPN user / client key.
type BotClient struct {
	ID        int64  `json:"id"`
	Name      string `json:"name"`
	Password  string `json:"password"`
	CreatedAt int64  `json:"created_at"`
	ExpiresAt int64  `json:"expires_at"`
	IsEnabled bool   `json:"is_enabled"`
	Notes     string `json:"notes,omitempty"`
}

type TelegramBotConfig struct {
	Token       string
	AdminIDs    []int64
	DBFile      string
	DefaultDays int
	ServerHost  string
	ListenSpec  string
	SNI         string
	CertPinSHA  string
}

type TelegramBot struct {
	cfg        TelegramBotConfig
	mu         sync.RWMutex
	clients    map[string]*BotClient // key: password
	clientsByID map[int64]*BotClient  // key: id
	userStates map[int64]string      // key: admin tg id -> state
	userStateData map[int64]int64    // key: admin tg id -> target client id
	userLang   map[int64]string      // key: admin tg id -> "en", "ru", "zh"
	httpClient *http.Client
	stopChan   chan struct{}
}

func NewTelegramBot(cfg TelegramBotConfig, masterPassword string) (*TelegramBot, error) {
	if cfg.DBFile == "" {
		cfg.DBFile = "aetheria_users.json"
	}
	dir := filepath.Dir(cfg.DBFile)
	if dir != "" && dir != "." {
		_ = os.MkdirAll(dir, 0o700)
	}
	if cfg.DefaultDays <= 0 {
		cfg.DefaultDays = 30
	}
	if cfg.ServerHost == "" {
		cfg.ServerHost = "YOUR_SERVER_IP"
	}
	if cfg.SNI == "" {
		cfg.SNI = "bing.com"
	}

	bot := &TelegramBot{
		cfg:           cfg,
		clients:       make(map[string]*BotClient),
		clientsByID:   make(map[int64]*BotClient),
		userStates:    make(map[int64]string),
		userStateData: make(map[int64]int64),
		userLang:      make(map[int64]string),
		httpClient:    &http.Client{Timeout: 35 * time.Second},
		stopChan:      make(chan struct{}),
	}

	bot.loadClients()

	// Ensure master static password is retained for 10 years
	if masterPassword != "" {
		bot.ensureMasterPassword(masterPassword)
	}

	return bot, nil
}

func (b *TelegramBot) ensureMasterPassword(pass string) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if _, exists := b.clients[pass]; !exists {
		now := time.Now().Unix()
		tenYears := now + (3650 * 86400)
		c := &BotClient{
			ID:        1,
			Name:      "Primary Master Key",
			Password:  pass,
			CreatedAt: now,
			ExpiresAt: tenYears,
			IsEnabled: true,
			Notes:     "Default server admin key",
		}
		b.clients[pass] = c
		b.clientsByID[1] = c
		b.saveClientsLocked()
	}
}

func (b *TelegramBot) loadClients() {
	b.mu.Lock()
	defer b.mu.Unlock()

	data, err := os.ReadFile(b.cfg.DBFile)
	if err != nil {
		return
	}
	_ = os.Chmod(b.cfg.DBFile, 0o600)
	var list []*BotClient
	if err := json.Unmarshal(data, &list); err != nil {
		return
	}
	for _, c := range list {
		b.clients[c.Password] = c
		b.clientsByID[c.ID] = c
	}
}

func (b *TelegramBot) saveClientsLocked() {
	var list []*BotClient
	for _, c := range b.clientsByID {
		list = append(list, c)
	}
	data, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return
	}
	tmp := b.cfg.DBFile + ".tmp"
	_ = os.WriteFile(tmp, data, 0o600)
	_ = os.Rename(tmp, b.cfg.DBFile)
	_ = os.Chmod(b.cfg.DBFile, 0o600)
}

// Authenticate implements server.Authenticator for Aetheria QUIC engine.
func (b *TelegramBot) Authenticate(addr net.Addr, auth string, tx uint64) (ok bool, id string) {
	b.mu.RLock()
	defer b.mu.RUnlock()

	c, exists := b.clients[auth]
	if !exists {
		return false, ""
	}
	if !c.IsEnabled {
		return false, ""
	}
	if time.Now().Unix() > c.ExpiresAt {
		return false, ""
	}
	return true, c.Name
}

func (b *TelegramBot) isAdmin(userID int64) bool {
	if len(b.cfg.AdminIDs) == 0 {
		return false // Secure fail-closed: reject all admin actions if no admin IDs configured
	}
	for _, id := range b.cfg.AdminIDs {
		if id == userID {
			return true
		}
	}
	return false
}

// ActivePasswords returns all currently enabled, non-expired client passwords
// for deriving live STUN short-term integrity secrets.
func (b *TelegramBot) ActivePasswords() []string {
	if b == nil {
		return nil
	}
	b.mu.RLock()
	defer b.mu.RUnlock()

	now := time.Now().Unix()
	out := make([]string, 0, len(b.clients))
	for _, c := range b.clients {
		if c == nil || !c.IsEnabled || now > c.ExpiresAt || c.Password == "" {
			continue
		}
		out = append(out, c.Password)
	}
	return out
}

func (b *TelegramBot) isWebRTC() bool {
	// Aetheria is WebRTC-native; defaults to WebRTC framing unless disabled
	return true
}

func (b *TelegramBot) BuildLink(password string, clientName string) (link string, isWebRTC bool, portsDesc string) {
	isWebRTC = b.isWebRTC()
	host := b.cfg.ServerHost
	sni := b.cfg.SNI

	var portSpec string
	var tag string
	if isWebRTC {
		if strings.Contains(b.cfg.ListenSpec, ",") {
			clean := strings.ReplaceAll(b.cfg.ListenSpec, ":", "")
			portSpec = host + ":" + clean
		} else if p := strings.TrimPrefix(b.cfg.ListenSpec, ":"); p != "" {
			portSpec = host + ":" + p
		} else {
			portSpec = host + ":3478"
		}
		tag = "Aetheria-WebRTC"
		if strings.TrimPrefix(b.cfg.ListenSpec, ":") == "19302" {
			portsDesc = "STUN 19302"
		} else {
			portsDesc = "STUN 3478, RTP"
		}
	} else {
		p := "443"
		if b.cfg.ListenSpec != "" {
			parts := strings.Split(b.cfg.ListenSpec, ",")
			p = strings.TrimPrefix(parts[0], ":")
		}
		portSpec = host + ":" + p
		tag = "Aetheria-Fast"
		portsDesc = "QUIC " + p
	}

	var params []string
	if b.cfg.CertPinSHA != "" {
		params = append(params, "pinSHA256="+b.cfg.CertPinSHA)
	} else {
		params = append(params, "insecure=1")
	}
	if sni != "" {
		params = append(params, "sni="+url.QueryEscape(sni))
	}
	if isWebRTC {
		params = append(params, "obfs=webrtc")
	}

	query := ""
	if len(params) > 0 {
		query = "?" + strings.Join(params, "&")
	}

	if clientName != "" {
		tag += "-" + clientName
	}

	link = fmt.Sprintf("aetheria://%s@%s/%s#%s", password, portSpec, query, tag)
	return link, isWebRTC, portsDesc
}

func (b *TelegramBot) Start() {
	if b.cfg.Token == "" {
		return
	}
	if len(b.cfg.AdminIDs) == 0 {
		logger.Warn("Telegram Bot started without any admin IDs configured (bot.adminIds is empty). All admin actions will be rejected until admin IDs are added!")
	}
	logger.Info("Starting Aetheria embedded Telegram Bot",
		zap.Int("admins", len(b.cfg.AdminIDs)),
		zap.Bool("webrtc", b.isWebRTC()),
	)
	go b.pollLoop()
}

func (b *TelegramBot) Stop() {
	close(b.stopChan)
}

func (b *TelegramBot) pollLoop() {
	var offset int64 = 0
	for {
		select {
		case <-b.stopChan:
			return
		default:
		}

		updates, err := b.getUpdates(offset, 25)
		if err != nil {
			time.Sleep(3 * time.Second)
			continue
		}

		for _, u := range updates {
			if u.UpdateID >= offset {
				offset = u.UpdateID + 1
			}
			b.handleUpdate(u)
		}
	}
}

// Telegram API types
type tgUpdate struct {
	UpdateID      int64            `json:"update_id"`
	Message       *tgMessage       `json:"message"`
	CallbackQuery *tgCallbackQuery `json:"callback_query"`
}

type tgMessage struct {
	MessageID int64   `json:"message_id"`
	From      *tgUser `json:"from"`
	Chat      *tgChat `json:"chat"`
	Text      string  `json:"text"`
}

type tgCallbackQuery struct {
	ID      string     `json:"id"`
	From    *tgUser    `json:"from"`
	Message *tgMessage `json:"message"`
	Data    string     `json:"data"`
}

type tgUser struct {
	ID        int64  `json:"id"`
	FirstName string `json:"first_name"`
	Username  string `json:"username"`
}

type tgChat struct {
	ID int64 `json:"id"`
}

type tgInlineKeyboard struct {
	InlineKeyboard [][]tgInlineButton `json:"inline_keyboard"`
}

type tgInlineButton struct {
	Text         string `json:"text"`
	CallbackData string `json:"callback_data"`
}

func (b *TelegramBot) getUpdates(offset int64, timeout int) ([]tgUpdate, error) {
	endpoint := fmt.Sprintf("https://api.telegram.org/bot%s/getUpdates?offset=%d&timeout=%d", b.cfg.Token, offset, timeout)
	resp, err := b.httpClient.Get(endpoint)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	var res struct {
		OK     bool       `json:"ok"`
		Result []tgUpdate `json:"result"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&res); err != nil {
		return nil, err
	}
	return res.Result, nil
}

func (b *TelegramBot) answerCallback(id string, text string, showAlert bool) {
	data := map[string]any{
		"callback_query_id": id,
	}
	if text != "" {
		data["text"] = text
		data["show_alert"] = showAlert
	}
	b.apiCall("answerCallbackQuery", data)
}

func (b *TelegramBot) sendMessage(chatID int64, text string, kb *tgInlineKeyboard) (int64, error) {
	data := map[string]any{
		"chat_id":    chatID,
		"text":       text,
		"parse_mode": "HTML",
	}
	if kb != nil {
		data["reply_markup"] = kb
	}
	res, err := b.apiCall("sendMessage", data)
	if err != nil {
		return 0, err
	}
	var r struct {
		Result struct {
			MessageID int64 `json:"message_id"`
		} `json:"result"`
	}
	_ = json.Unmarshal(res, &r)
	return r.Result.MessageID, nil
}

func (b *TelegramBot) editMessage(chatID int64, msgID int64, text string, kb *tgInlineKeyboard) error {
	data := map[string]any{
		"chat_id":    chatID,
		"message_id": msgID,
		"text":       text,
		"parse_mode": "HTML",
	}
	if kb != nil {
		data["reply_markup"] = kb
	}
	_, err := b.apiCall("editMessageText", data)
	return err
}

func (b *TelegramBot) deleteMessage(chatID int64, msgID int64) {
	data := map[string]any{
		"chat_id":    chatID,
		"message_id": msgID,
	}
	_, _ = b.apiCall("deleteMessage", data)
}

func (b *TelegramBot) sendPhoto(chatID int64, photo []byte, caption string, kb *tgInlineKeyboard) error {
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)

	_ = w.WriteField("chat_id", strconv.FormatInt(chatID, 10))
	_ = w.WriteField("caption", caption)
	_ = w.WriteField("parse_mode", "HTML")
	if kb != nil {
		kbBytes, _ := json.Marshal(kb)
		_ = w.WriteField("reply_markup", string(kbBytes))
	}

	part, err := w.CreateFormFile("photo", "qrcode.png")
	if err != nil {
		return err
	}
	if _, err := part.Write(photo); err != nil {
		return err
	}
	_ = w.Close()

	endpoint := fmt.Sprintf("https://api.telegram.org/bot%s/sendPhoto", b.cfg.Token)
	req, err := http.NewRequest("POST", endpoint, &buf)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", w.FormDataContentType())

	resp, err := b.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	return nil
}

func (b *TelegramBot) apiCall(method string, payload any) ([]byte, error) {
	jb, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	endpoint := fmt.Sprintf("https://api.telegram.org/bot%s/%s", b.cfg.Token, method)
	resp, err := b.httpClient.Post(endpoint, "application/json", bytes.NewReader(jb))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	return io.ReadAll(resp.Body)
}


var botI18n = map[string]map[string]string{
	"en": {
		"access_denied":        "⛔ <b>Access Denied.</b>\nYour Telegram ID: <code>%d</code>",
		"access_denied_short":  "⛔ Access Denied!",
		"btn_cancel":           "❌ Cancel",
		"btn_create_key":       "➕ Create Key",
		"btn_list_keys":        "📋 Key List (%d)",
		"btn_stats":            "📊 Statistics",
		"btn_main_menu":        "🔙 Main Menu",
		"btn_back_list":        "🔙 Back to List",
		"btn_extend_30":        "➕ Extend (+30d)",
		"btn_extend_menu":      "⏱ Extend...",
		"btn_copy_link":        "📋 Copy Link",
		"btn_qr":               "📱 QR Code",
		"btn_disable":          "⏸ Disable",
		"btn_enable":           "▶️ Enable",
		"btn_delete":           "🗑 Delete Key",
		"btn_delete_confirm":   "⚠️ Yes, delete permanently",
		"btn_lang":             "🌐 Language (%s)",
		"menu_title":           "👑 <b>Aetheria Control Panel</b>",
		"menu_summary":         "📊 <b>Summary:</b>\n• Total keys: <b>%d</b>\n• 🟢 Active: <b>%d</b>\n• 🔴 Expired: <b>%d</b>\n• ⏸ Paused: <b>%d</b>\n\n⚙️ <b>Server Mode:</b> <code>%s</code>\n🛡 <b>TLS:</b> <code>SHA-256 Pinning + Insecure Bypass</code>\n\nChoose an action below:",
		"mode_quic":            "⚡ Standard QUIC (port 443)",
		"mode_webrtc":          "📞 WebRTC Voice (STUN 3478, RTP)",
		"create_prompt":        "➕ <b>Create New Aetheria Key</b>\n\nEnter key label or description:\n<i>(e.g.: Alice, Bob, Laptop)</i>\n\nOr click Cancel:",
		"prompt_custom_days":   "✏️ <b>Enter number of days to extend:</b>\n<i>(e.g.: 10, 45, 180)</i>",
		"prompt_positive_days": "⚠️ Please enter a positive number of days (e.g. <code>30</code>):",
		"confirm_delete_text":  "⚠️ <b>Delete this key permanently?</b>\nTraffic will be terminated immediately.",
		"status_paused":        "Paused",
		"status_expired":       "Expired",
		"status_days":          "%d d.",
		"list_title":           "📋 <b>List of Keys:</b>\n\n<i>Click on a key to manage, extend, or retrieve connection link:</i>",
		"card_title":           "🔑 <b>Key:</b> <b>%s</b>\n🆔 ID: <code>%d</code>\n📡 Mode: <code>%s (%s)</code>\n\n📌 <b>Status:</b> %s\n📅 <b>Expires:</b> <code>%s</code>\n🕒 Created: %s\n\n🔗 <b>Link:</b>\n<code>%s</code>",
		"status_manually_disabled": "⏸ Disabled manually",
		"status_card_expired":  "🔴 EXPIRED (Traffic blocked)",
		"status_card_active":   "🟢 Active (%d d. %d h. remaining)",
		"key_created_caption":  "🎉 <b>Key «%s» created!</b>\n\n⏳ Duration: <b>%d days</b> (until <code>%s</code>)\n📡 Mode: <code>%s (%s)</code>\n\n🔗 <b>Connection Link:</b>\n<code>%s</code>\n\n<i>(Tap link above to copy)</i>",
		"extend_title":         "⏱ <b>Select extension period:</b>",
		"extend_custom_btn":    "✏️ Enter custom days",
		"qr_caption":           "📱 <b>QR Code for «%s»</b>\n\nScan in Aetheria / Bedlam / Streisand / NekoBox.\n\n<code>%s</code>",
		"text_link_caption":    "🔗 <b>Connection link for «%s»:</b>\n\n<code>%s</code>\n\n<i>(Tap link text to copy)</i>",
		"stats_title":          "📊 <b>Aetheria Server Statistics:</b>\n\n👥 Registered clients: <b>%d</b>\n🟢 Active (routing): <b>%d</b>\n🔴 Blocked / Expired: <b>%d</b>\n\n🌐 Server: <code>%s</code>\n🔒 SNI: <code>%s</code>\n📞 WebRTC Evasion: <code>%v</code>",
		"choose_lang":          "🌐 <b>Select Language:</b>",
		"days_suffix":          "+%d days",
	},
	"ru": {
		"access_denied":        "⛔ <b>Доступ запрещен.</b>\nВаш Telegram ID: <code>%d</code>",
		"access_denied_short":  "⛔ Доступ запрещен!",
		"btn_cancel":           "❌ Отмена",
		"btn_create_key":       "➕ Создать новый ключ",
		"btn_list_keys":        "📋 Список ключей (%d)",
		"btn_stats":            "📊 Статистика",
		"btn_main_menu":        "🔙 Главное меню",
		"btn_back_list":        "🔙 Назад к списку",
		"btn_extend_30":        "➕ Продлить (+30 дн.)",
		"btn_extend_menu":      "⏱ Продлить...",
		"btn_copy_link":        "📋 Скопировать ссылку",
		"btn_qr":               "📱 QR-код",
		"btn_disable":          "⏸ Отключить",
		"btn_enable":           "▶️ Включить",
		"btn_delete":           "🗑 Удалить ключ",
		"btn_delete_confirm":   "⚠️ Да, удалить навсегда",
		"btn_lang":             "🌐 Язык (%s)",
		"menu_title":           "👑 <b>Панель управления Aetheria</b>",
		"menu_summary":         "📊 <b>Краткая сводка:</b>\n• Всего ключей: <b>%d</b>\n• 🟢 Активных: <b>%d</b>\n• 🔴 Истекших: <b>%d</b>\n• ⏸ На паузе: <b>%d</b>\n\n⚙️ <b>Режим сервера:</b> <code>%s</code>\n🛡 <b>TLS Защита:</b> <code>SHA-256 Pinning + Insecure Bypass</code>\n\nВыберите действие ниже:",
		"mode_quic":            "⚡ Стандартный QUIC (порт 443)",
		"mode_webrtc":          "📞 WebRTC Voice (STUN 3478, 19302, RTP)",
		"create_prompt":        "➕ <b>Создание нового ключа Aetheria</b>\n\nВведите имя или описание ключа:\n<i>(например: User1, Laptop, Mobile)</i>\n\nИли нажмите Отмена:",
		"prompt_custom_days":   "✏️ <b>Введите количество дней для продления:</b>\n<i>(например: 10, 45, 180)</i>",
		"prompt_positive_days": "⚠️ Пожалуйста, введите положительное число дней (например, <code>30</code>):",
		"confirm_delete_text":  "⚠️ <b>Удалить этот ключ навсегда?</b>\nТрафик по нему будет немедленно прекращен.",
		"status_paused":        "Пауза",
		"status_expired":       "Истек",
		"status_days":          "%d дн.",
		"list_title":           "📋 <b>Список всех ключей:</b>\n\n<i>Нажмите на ключ для управления, продления или получения ссылки:</i>",
		"card_title":           "🔑 <b>Ключ:</b> <b>%s</b>\n🆔 ID: <code>%d</code>\n📡 Режим: <code>%s (%s)</code>\n\n📌 <b>Статус:</b> %s\n📅 <b>Действует до:</b> <code>%s</code>\n🕒 Создан: %s\n\n🔗 <b>Ссылка:</b>\n<code>%s</code>",
		"status_manually_disabled": "⏸ Отключен вручную",
		"status_card_expired":  "🔴 СРОК ИСТЕК (трафик заблокирован)",
		"status_card_active":   "🟢 Активен (осталось %d дн. %d ч.)",
		"key_created_caption":  "🎉 <b>Ключ «%s» успешно создан!</b>\n\n⏳ Срок: <b>%d дней</b> (до <code>%s</code>)\n📡 Режим: <code>%s (%s)</code>\n\n🔗 <b>Ссылка для подключения:</b>\n<code>%s</code>\n\n<i>(Нажмите на ссылку для быстрого копирования)</i>",
		"extend_title":         "⏱ <b>Выберите период продления ключа:</b>",
		"extend_custom_btn":    "✏️ Ввести другое число дней",
		"qr_caption":           "📱 <b>QR-код для «%s»</b>\n\nОтсканируйте в Aetheria / Bedlam / Streisand / NekoBox.\n\n<code>%s</code>",
		"text_link_caption":    "🔗 <b>Ссылка подключения для «%s»:</b>\n\n<code>%s</code>\n\n<i>(Нажмите на текст ссылки выше для копирования)</i>",
		"stats_title":          "📊 <b>Статистика сервера Aetheria:</b>\n\n👥 Всего клиентов в базе: <b>%d</b>\n🟢 Активных: <b>%d</b>\n🔴 Заблокированных / Истекших: <b>%d</b>\n\n🌐 Сервер: <code>%s</code>\n🔒 SNI: <code>%s</code>\n📞 WebRTC Evasion: <code>%v</code>",
		"choose_lang":          "🌐 <b>Выберите язык интерфейса:</b>",
		"days_suffix":          "+%d дней",
	},
	"zh": {
		"access_denied":        "⛔ <b>访问被拒绝。</b>\n您的 Telegram ID: <code>%d</code>",
		"access_denied_short":  "⛔ 访问被拒绝！",
		"btn_cancel":           "❌ 取消",
		"btn_create_key":       "➕ 创建新密钥",
		"btn_list_keys":        "📋 密钥列表 (%d)",
		"btn_stats":            "📊 统计信息",
		"btn_main_menu":        "🔙 主菜单",
		"btn_back_list":        "🔙 返回列表",
		"btn_extend_30":        "➕ 续期 (+30天)",
		"btn_extend_menu":      "⏱ 续期选项...",
		"btn_copy_link":        "📋 复制链接",
		"btn_qr":               "📱 二维码",
		"btn_disable":          "⏸ 暂停",
		"btn_enable":           "▶️ 启用",
		"btn_delete":           "🗑 删除密钥",
		"btn_delete_confirm":   "⚠️ 确认永久删除",
		"btn_lang":             "🌐 语言 (%s)",
		"menu_title":           "👑 <b>Aetheria 控制面板</b>",
		"menu_summary":         "📊 <b>概览：</b>\n• 总密钥数: <b>%d</b>\n• 🟢 活跃: <b>%d</b>\n• 🔴 已过期: <b>%d</b>\n• ⏸ 已暂停: <b>%d</b>\n\n⚙️ <b>服务器模式:</b> <code>%s</code>\n🛡 <b>TLS 保护:</b> <code>SHA-256 Pinning + Insecure Bypass</code>\n\n请选择下方操作：",
		"mode_quic":            "⚡ 标准 QUIC (端口 443)",
		"mode_webrtc":          "📞 WebRTC 伪装 (STUN 3478, RTP)",
		"create_prompt":        "➕ <b>创建新的 Aetheria 密钥</b>\n\n请输入密钥名称或备注：\n<i>(例如: User1, Laptop, Mobile)</i>\n\n或点击取消：",
		"prompt_custom_days":   "✏️ <b>请输入续期天数：</b>\n<i>(例如: 10, 45, 180)</i>",
		"prompt_positive_days": "⚠️ 请输入正整数天数 (例如 <code>30</code>)：",
		"confirm_delete_text":  "⚠️ <b>永久删除此密钥？</b>\n流量将立即被中断。",
		"status_paused":        "暂停",
		"status_expired":       "已过期",
		"status_days":          "%d 天",
		"list_title":           "📋 <b>所有密钥列表：</b>\n\n<i>点击密钥进行管理、续期或获取连接链接：</i>",
		"card_title":           "🔑 <b>密钥：</b> <b>%s</b>\n🆔 ID: <code>%d</code>\n📡 模式: <code>%s (%s)</code>\n\n📌 <b>状态:</b> %s\n📅 <b>到期时间:</b> <code>%s</code>\n🕒 创建于: %s\n\n🔗 <b>连接链接：</b>\n<code>%s</code>",
		"status_manually_disabled": "⏸ 手动禁用",
		"status_card_expired":  "🔴 已过期 (流量已拦截)",
		"status_card_active":   "🟢 活跃 (剩余 %d 天 %d 小时)",
		"key_created_caption":  "🎉 <b>密钥「%s」创建成功！</b>\n\n⏳ 有效期: <b>%d 天</b> (至 <code>%s</code>)\n📡 模式: <code>%s (%s)</code>\n\n🔗 <b>连接链接：</b>\n<code>%s</code>\n\n<i>(点击上方链接直接复制)</i>",
		"extend_title":         "⏱ <b>请选择续期时长：</b>",
		"extend_custom_btn":    "✏️ 输入自定义天数",
		"qr_caption":           "📱 <b>「%s」的二维码</b>\n\n可在 Aetheria / Bedlam / Streisand / NekoBox 中扫描导入。\n\n<code>%s</code>",
		"text_link_caption":    "🔗 <b>「%s」连接链接：</b>\n\n<code>%s</code>\n\n<i>(点击上方链接复制)</i>",
		"stats_title":          "📊 <b>Aetheria 服务器统计：</b>\n\n👥 客户端总数: <b>%d</b>\n🟢 活跃中: <b>%d</b>\n🔴 已阻止/过期: <b>%d</b>\n\n🌐 服务器: <code>%s</code>\n🔒 SNI: <code>%s</code>\n📞 WebRTC 规避: <code>%v</code>",
		"choose_lang":          "🌐 <b>请选择界面语言：</b>",
		"days_suffix":          "+%d天",
	},
}

func (b *TelegramBot) getLang(userID int64) string {
	b.mu.RLock()
	defer b.mu.RUnlock()
	if lang, ok := b.userLang[userID]; ok && lang != "" {
		return lang
	}
	return "en"
}

func (b *TelegramBot) setLang(userID int64, lang string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.userLang[userID] = lang
}

func (b *TelegramBot) t(lang, key string, args ...any) string {
	dict, ok := botI18n[lang]
	if !ok {
		dict = botI18n["en"]
	}
	tpl, ok := dict[key]
	if !ok {
		tpl = botI18n["en"][key]
	}
	if len(args) > 0 {
		return fmt.Sprintf(tpl, args...)
	}
	return tpl
}

func (b *TelegramBot) sendLangMenu(chatID int64, editMsgID int64) {
	lang := b.getLang(chatID)
	text := b.t(lang, "choose_lang")
	kb := &tgInlineKeyboard{
		InlineKeyboard: [][]tgInlineButton{
			{
				{Text: "🇬🇧 English", CallbackData: "setlang_en"},
				{Text: "🇷🇺 Русский", CallbackData: "setlang_ru"},
				{Text: "🇨🇳 简体中文", CallbackData: "setlang_zh"},
			},
			{
				{Text: b.t(lang, "btn_main_menu"), CallbackData: "main_menu"},
			},
		},
	}
	if editMsgID > 0 {
		if err := b.editMessage(chatID, editMsgID, text, kb); err == nil {
			return
		}
	}
	_, _ = b.sendMessage(chatID, text, kb)
}

func (b *TelegramBot) handleUpdate(u tgUpdate) {
	if u.CallbackQuery != nil {
		b.handleCallback(u.CallbackQuery)
		return
	}
	if u.Message != nil {
		b.handleMessage(u.Message)
		return
	}
}

func (b *TelegramBot) handleMessage(m *tgMessage) {
	if m.From == nil {
		return
	}
	userID := m.From.ID
	lang := b.getLang(userID)

	if !b.isAdmin(userID) {
		b.sendMessage(m.Chat.ID, b.t(lang, "access_denied", userID), nil)
		return
	}

	text := strings.TrimSpace(m.Text)

	if strings.HasPrefix(text, "/lang") {
		parts := strings.Fields(text)
		if len(parts) >= 2 {
			l := strings.ToLower(parts[1])
			if l == "ru" || l == "zh" || l == "en" {
				b.setLang(userID, l)
				b.sendMainMenu(m.Chat.ID, 0)
				return
			}
		}
		b.sendLangMenu(m.Chat.ID, 0)
		return
	}

	// Command check
	if strings.HasPrefix(text, "/start") || strings.HasPrefix(text, "/menu") || strings.HasPrefix(text, "/cancel") {
		b.mu.Lock()
		delete(b.userStates, userID)
		delete(b.userStateData, userID)
		b.mu.Unlock()
		b.sendMainMenu(m.Chat.ID, 0)
		return
	}

	// State check
	b.mu.Lock()
	state, hasState := b.userStates[userID]
	targetClientID := b.userStateData[userID]
	b.mu.Unlock()

	if hasState {
		switch state {
		case "waiting_key_name":
			b.mu.Lock()
			delete(b.userStates, userID)
			b.mu.Unlock()
			b.processCreateKey(m.Chat.ID, text)
			return

		case "waiting_custom_days":
			b.mu.Lock()
			delete(b.userStates, userID)
			delete(b.userStateData, userID)
			b.mu.Unlock()

			days, err := strconv.Atoi(text)
			if err != nil || days <= 0 {
				b.sendMessage(m.Chat.ID, b.t(lang, "prompt_positive_days"), nil)
				return
			}
			b.processExtendKey(m.Chat.ID, 0, targetClientID, days)
			return
		}
	}

	// Default fallback
	b.sendMainMenu(m.Chat.ID, 0)
}

func (b *TelegramBot) handleCallback(cb *tgCallbackQuery) {
	defer b.answerCallback(cb.ID, "", false)

	if cb.From == nil || cb.Message == nil {
		return
	}
	userID := cb.From.ID
	chatID := cb.Message.Chat.ID
	msgID := cb.Message.MessageID
	lang := b.getLang(userID)

	if !b.isAdmin(userID) {
		b.answerCallback(cb.ID, b.t(lang, "access_denied_short"), true)
		return
	}

	// Reset any waiting state on navigation
	b.mu.Lock()
	delete(b.userStates, userID)
	delete(b.userStateData, userID)
	b.mu.Unlock()

	data := cb.Data

	switch {
	case data == "main_menu":
		b.sendMainMenu(chatID, msgID)

	case data == "menu_lang":
		b.sendLangMenu(chatID, msgID)

	case strings.HasPrefix(data, "setlang_"):
		newLang := strings.TrimPrefix(data, "setlang_")
		b.setLang(userID, newLang)
		b.sendMainMenu(chatID, msgID)

	case data == "create_key":
		b.mu.Lock()
		b.userStates[userID] = "waiting_key_name"
		b.mu.Unlock()
		kb := &tgInlineKeyboard{
			InlineKeyboard: [][]tgInlineButton{
				{{Text: b.t(lang, "btn_cancel"), CallbackData: "main_menu"}},
			},
		}
		text := b.t(lang, "create_prompt")
		_ = b.editMessage(chatID, msgID, text, kb)

	case data == "list_keys":
		b.sendClientsList(chatID, msgID)

	case strings.HasPrefix(data, "view_"):
		idStr := strings.TrimPrefix(data, "view_")
		id, _ := strconv.ParseInt(idStr, 10, 64)
		b.sendClientCard(chatID, msgID, id)

	case strings.HasPrefix(data, "ext30_"):
		idStr := strings.TrimPrefix(data, "ext30_")
		id, _ := strconv.ParseInt(idStr, 10, 64)
		b.processExtendKey(chatID, msgID, id, 30)

	case strings.HasPrefix(data, "extmenu_"):
		idStr := strings.TrimPrefix(data, "extmenu_")
		id, _ := strconv.ParseInt(idStr, 10, 64)
		b.sendExtendMenu(chatID, msgID, id)

	case strings.HasPrefix(data, "doext_"):
		parts := strings.Split(data, "_")
		if len(parts) >= 3 {
			id, _ := strconv.ParseInt(parts[1], 10, 64)
			days, _ := strconv.Atoi(parts[2])
			b.processExtendKey(chatID, msgID, id, days)
		}

	case strings.HasPrefix(data, "customext_"):
		idStr := strings.TrimPrefix(data, "customext_")
		id, _ := strconv.ParseInt(idStr, 10, 64)
		b.mu.Lock()
		b.userStates[userID] = "waiting_custom_days"
		b.userStateData[userID] = id
		b.mu.Unlock()
		kb := &tgInlineKeyboard{
			InlineKeyboard: [][]tgInlineButton{
				{{Text: b.t(lang, "btn_cancel"), CallbackData: fmt.Sprintf("view_%d", id)}},
			},
		}
		_ = b.editMessage(chatID, msgID, b.t(lang, "prompt_custom_days"), kb)

	case strings.HasPrefix(data, "toggle_"):
		idStr := strings.TrimPrefix(data, "toggle_")
		id, _ := strconv.ParseInt(idStr, 10, 64)
		b.processToggleKey(chatID, msgID, id)

	case strings.HasPrefix(data, "delconfirm_"):
		idStr := strings.TrimPrefix(data, "delconfirm_")
		id, _ := strconv.ParseInt(idStr, 10, 64)
		kb := &tgInlineKeyboard{
			InlineKeyboard: [][]tgInlineButton{
				{
					{Text: b.t(lang, "btn_delete_confirm"), CallbackData: fmt.Sprintf("dodel_%d", id)},
					{Text: b.t(lang, "btn_cancel"), CallbackData: fmt.Sprintf("view_%d", id)},
				},
			},
		}
		_ = b.editMessage(chatID, msgID, b.t(lang, "confirm_delete_text"), kb)

	case strings.HasPrefix(data, "dodel_"):
		idStr := strings.TrimPrefix(data, "dodel_")
		id, _ := strconv.ParseInt(idStr, 10, 64)
		b.processDeleteKey(chatID, msgID, id)

	case strings.HasPrefix(data, "qr_"):
		idStr := strings.TrimPrefix(data, "qr_")
		id, _ := strconv.ParseInt(idStr, 10, 64)
		b.sendQRPhoto(chatID, id)

	case strings.HasPrefix(data, "link_"):
		idStr := strings.TrimPrefix(data, "link_")
		id, _ := strconv.ParseInt(idStr, 10, 64)
		b.sendTextLink(chatID, id)

	case data == "stats":
		b.sendStats(chatID, msgID)
	}
}

func (b *TelegramBot) sendMainMenu(chatID int64, editMsgID int64) {
	lang := b.getLang(chatID)
	b.mu.RLock()
	total := len(b.clientsByID)
	active := 0
	expired := 0
	disabled := 0
	now := time.Now().Unix()
	for _, c := range b.clientsByID {
		if !c.IsEnabled {
			disabled++
		} else if c.ExpiresAt <= now {
			expired++
		} else {
			active++
		}
	}
	b.mu.RUnlock()

	modeName := b.t(lang, "mode_quic")
	if b.isWebRTC() {
		modeName = b.t(lang, "mode_webrtc")
	}

	text := fmt.Sprintf("%s\n\n%s", b.t(lang, "menu_title"), b.t(lang, "menu_summary", total, active, expired, disabled, modeName))

	kb := &tgInlineKeyboard{
		InlineKeyboard: [][]tgInlineButton{
			{{Text: b.t(lang, "btn_create_key"), CallbackData: "create_key"}},
			{
				{Text: b.t(lang, "btn_list_keys", total), CallbackData: "list_keys"},
				{Text: b.t(lang, "btn_stats"), CallbackData: "stats"},
			},
			{
				{Text: b.t(lang, "btn_lang", strings.ToUpper(lang)), CallbackData: "menu_lang"},
			},
		},
	}

	if editMsgID > 0 {
		if err := b.editMessage(chatID, editMsgID, text, kb); err == nil {
			return
		}
	}
	_, _ = b.sendMessage(chatID, text, kb)
}

func (b *TelegramBot) sendClientsList(chatID int64, editMsgID int64) {
	lang := b.getLang(chatID)
	b.mu.RLock()
	var list []*BotClient
	for _, c := range b.clientsByID {
		list = append(list, c)
	}
	b.mu.RUnlock()

	now := time.Now().Unix()
	var buttons [][]tgInlineButton

	for _, c := range list {
		icon := "🟢"
		status := ""
		if !c.IsEnabled {
			icon = "⏸"
			status = b.t(lang, "status_paused")
		} else if c.ExpiresAt <= now {
			icon = "🔴"
			status = b.t(lang, "status_expired")
		} else {
			diffDays := (c.ExpiresAt - now) / 86400
			status = b.t(lang, "status_days", diffDays)
		}

		btnText := fmt.Sprintf("%s %s (%s)", icon, c.Name, status)
		buttons = append(buttons, []tgInlineButton{
			{Text: btnText, CallbackData: fmt.Sprintf("view_%d", c.ID)},
		})
	}

	buttons = append(buttons, []tgInlineButton{
		{Text: b.t(lang, "btn_create_key"), CallbackData: "create_key"},
		{Text: b.t(lang, "btn_main_menu"), CallbackData: "main_menu"},
	})

	kb := &tgInlineKeyboard{InlineKeyboard: buttons}
	text := b.t(lang, "list_title")

	if editMsgID > 0 {
		if err := b.editMessage(chatID, editMsgID, text, kb); err == nil {
			return
		}
	}
	_, _ = b.sendMessage(chatID, text, kb)
}

func (b *TelegramBot) sendClientCard(chatID int64, editMsgID int64, clientID int64) {
	lang := b.getLang(chatID)
	b.mu.RLock()
	client, exists := b.clientsByID[clientID]
	b.mu.RUnlock()

	if !exists {
		b.sendClientsList(chatID, editMsgID)
		return
	}

	now := time.Now().Unix()
	statusStr := ""
	if !client.IsEnabled {
		statusStr = b.t(lang, "status_manually_disabled")
	} else if client.ExpiresAt <= now {
		statusStr = b.t(lang, "status_card_expired")
	} else {
		diff := client.ExpiresAt - now
		days := diff / 86400
		hours := (diff % 86400) / 3600
		statusStr = b.t(lang, "status_card_active", days, hours)
	}

	link, isWebRTC, modeDesc := b.BuildLink(client.Password, client.Name)
	webrtcBadge := b.t(lang, "mode_quic")
	if isWebRTC {
		webrtcBadge = b.t(lang, "mode_webrtc")
	}

	toggleText := b.t(lang, "btn_disable")
	if !client.IsEnabled {
		toggleText = b.t(lang, "btn_enable")
	}

	expDate := time.Unix(client.ExpiresAt, 0).Format("02.01.2006 15:04")
	createDate := time.Unix(client.CreatedAt, 0).Format("02.01.2006 15:04")

	text := b.t(lang, "card_title", client.Name, client.ID, webrtcBadge, modeDesc, statusStr, expDate, createDate, link)

	kb := &tgInlineKeyboard{
		InlineKeyboard: [][]tgInlineButton{
			{
				{Text: b.t(lang, "btn_extend_30"), CallbackData: fmt.Sprintf("ext30_%d", client.ID)},
				{Text: b.t(lang, "btn_extend_menu"), CallbackData: fmt.Sprintf("extmenu_%d", client.ID)},
			},
			{
				{Text: b.t(lang, "btn_copy_link"), CallbackData: fmt.Sprintf("link_%d", client.ID)},
				{Text: b.t(lang, "btn_qr"), CallbackData: fmt.Sprintf("qr_%d", client.ID)},
			},
			{
				{Text: toggleText, CallbackData: fmt.Sprintf("toggle_%d", client.ID)},
				{Text: b.t(lang, "btn_delete"), CallbackData: fmt.Sprintf("delconfirm_%d", client.ID)},
			},
			{
				{Text: b.t(lang, "btn_back_list"), CallbackData: "list_keys"},
			},
		},
	}

	if editMsgID > 0 {
		if err := b.editMessage(chatID, editMsgID, text, kb); err == nil {
			return
		}
	}
	_, _ = b.sendMessage(chatID, text, kb)
}

func (b *TelegramBot) processCreateKey(chatID int64, keyName string) {
	lang := b.getLang(chatID)
	if keyName == "" {
		keyName = "Client"
	}

	now := time.Now().Unix()
	expiresAt := now + int64(b.cfg.DefaultDays*86400)

	// Generate 24-char hex token
	tokenBytes := make([]byte, 12)
	_, _ = rand.Read(tokenBytes)
	password := hex.EncodeToString(tokenBytes)

	b.mu.Lock()
	var maxID int64 = 0
	for id := range b.clientsByID {
		if id > maxID {
			maxID = id
		}
	}
	newID := maxID + 1

	client := &BotClient{
		ID:        newID,
		Name:      keyName,
		Password:  password,
		CreatedAt: now,
		ExpiresAt: expiresAt,
		IsEnabled: true,
	}
	b.clients[password] = client
	b.clientsByID[newID] = client
	b.saveClientsLocked()
	b.mu.Unlock()

	link, isWebRTC, modeDesc := b.BuildLink(client.Password, client.Name)
	webrtcBadge := b.t(lang, "mode_quic")
	if isWebRTC {
		webrtcBadge = b.t(lang, "mode_webrtc")
	}
	expDate := time.Unix(expiresAt, 0).Format("02.01.2006 15:04")

	caption := b.t(lang, "key_created_caption", client.Name, b.cfg.DefaultDays, expDate, webrtcBadge, modeDesc, link)

	kb := &tgInlineKeyboard{
		InlineKeyboard: [][]tgInlineButton{
			{
				{Text: b.t(lang, "btn_extend_30"), CallbackData: fmt.Sprintf("ext30_%d", client.ID)},
				{Text: b.t(lang, "btn_copy_link"), CallbackData: fmt.Sprintf("link_%d", client.ID)},
			},
			{
				{Text: b.t(lang, "btn_main_menu"), CallbackData: "main_menu"},
			},
		},
	}

	// Generate QR code via rsc.io/qr
	qrCode, err := qr.Encode(link, qr.M)
	if err == nil {
		_ = b.sendPhoto(chatID, qrCode.PNG(), caption, kb)
	} else {
		_, _ = b.sendMessage(chatID, caption, kb)
	}
}

func (b *TelegramBot) processExtendKey(chatID int64, editMsgID int64, clientID int64, days int) {
	b.mu.Lock()
	client, exists := b.clientsByID[clientID]
	if exists {
		now := time.Now().Unix()
		if client.ExpiresAt < now {
			client.ExpiresAt = now + int64(days*86400)
		} else {
			client.ExpiresAt += int64(days * 86400)
		}
		b.saveClientsLocked()
	}
	b.mu.Unlock()

	if exists {
		b.sendClientCard(chatID, editMsgID, clientID)
	}
}

func (b *TelegramBot) sendExtendMenu(chatID int64, editMsgID int64, clientID int64) {
	lang := b.getLang(chatID)
	d7 := b.t(lang, "days_suffix", 7)
	d14 := b.t(lang, "days_suffix", 14)
	d30 := b.t(lang, "days_suffix", 30)
	d60 := b.t(lang, "days_suffix", 60)
	d90 := b.t(lang, "days_suffix", 90)
	d365 := b.t(lang, "days_suffix", 365)

	kb := &tgInlineKeyboard{
		InlineKeyboard: [][]tgInlineButton{
			{
				{Text: d7, CallbackData: fmt.Sprintf("doext_%d_7", clientID)},
				{Text: d14, CallbackData: fmt.Sprintf("doext_%d_14", clientID)},
				{Text: d30, CallbackData: fmt.Sprintf("doext_%d_30", clientID)},
			},
			{
				{Text: d60, CallbackData: fmt.Sprintf("doext_%d_60", clientID)},
				{Text: d90, CallbackData: fmt.Sprintf("doext_%d_90", clientID)},
				{Text: d365, CallbackData: fmt.Sprintf("doext_%d_365", clientID)},
			},
			{
				{Text: b.t(lang, "extend_custom_btn"), CallbackData: fmt.Sprintf("customext_%d", clientID)},
			},
			{
				{Text: b.t(lang, "btn_back_list"), CallbackData: fmt.Sprintf("view_%d", clientID)},
			},
		},
	}
	text := b.t(lang, "extend_title")
	_ = b.editMessage(chatID, editMsgID, text, kb)
}

func (b *TelegramBot) processToggleKey(chatID int64, editMsgID int64, clientID int64) {
	b.mu.Lock()
	client, exists := b.clientsByID[clientID]
	if exists {
		client.IsEnabled = !client.IsEnabled
		b.saveClientsLocked()
	}
	b.mu.Unlock()

	if exists {
		b.sendClientCard(chatID, editMsgID, clientID)
	}
}

func (b *TelegramBot) processDeleteKey(chatID int64, editMsgID int64, clientID int64) {
	b.mu.Lock()
	client, exists := b.clientsByID[clientID]
	if exists {
		delete(b.clients, client.Password)
		delete(b.clientsByID, clientID)
		b.saveClientsLocked()
	}
	b.mu.Unlock()

	b.sendClientsList(chatID, editMsgID)
}

func (b *TelegramBot) sendQRPhoto(chatID int64, clientID int64) {
	lang := b.getLang(chatID)
	b.mu.RLock()
	client, exists := b.clientsByID[clientID]
	b.mu.RUnlock()
	if !exists {
		return
	}

	link, _, _ := b.BuildLink(client.Password, client.Name)
	qrCode, err := qr.Encode(link, qr.M)
	if err != nil {
		return
	}
	caption := b.t(lang, "qr_caption", client.Name, link)
	_ = b.sendPhoto(chatID, qrCode.PNG(), caption, nil)
}

func (b *TelegramBot) sendTextLink(chatID int64, clientID int64) {
	lang := b.getLang(chatID)
	b.mu.RLock()
	client, exists := b.clientsByID[clientID]
	b.mu.RUnlock()
	if !exists {
		return
	}

	link, _, _ := b.BuildLink(client.Password, client.Name)
	text := b.t(lang, "text_link_caption", client.Name, link)
	_, _ = b.sendMessage(chatID, text, nil)
}

func (b *TelegramBot) sendStats(chatID int64, editMsgID int64) {
	lang := b.getLang(chatID)
	b.mu.RLock()
	total := len(b.clientsByID)
	active := 0
	expired := 0
	now := time.Now().Unix()
	for _, c := range b.clientsByID {
		if c.IsEnabled && c.ExpiresAt > now {
			active++
		} else {
			expired++
		}
	}
	b.mu.RUnlock()

	text := b.t(lang, "stats_title", total, active, expired, b.cfg.ServerHost, b.cfg.SNI, b.isWebRTC())

	kb := &tgInlineKeyboard{
		InlineKeyboard: [][]tgInlineButton{
			{{Text: b.t(lang, "btn_main_menu"), CallbackData: "main_menu"}},
		},
	}

	if editMsgID > 0 {
		if err := b.editMessage(chatID, editMsgID, text, kb); err == nil {
			return
		}
	}
	_, _ = b.sendMessage(chatID, text, kb)
}

// ComputeCertSHA256 returns hex-encoded SHA-256 fingerprint of the PEM certificate.
func ComputeCertSHA256(certPath string) string {
	if certPath == "" {
		return ""
	}
	data, err := os.ReadFile(certPath)
	if err != nil {
		return ""
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return ""
	}
	sum := sha256.Sum256(block.Bytes)
	return hex.EncodeToString(sum[:])
}

// CombineAuthenticator creates a composite authenticator that checks both
// static auth (if any) and the dynamic Telegram Bot client database.
type CombinedAuthenticator struct {
	StaticAuth  server.Authenticator
	BotAuth     *TelegramBot
	DynamicAuth *DynamicUserStore
}

func (c *CombinedAuthenticator) Authenticate(addr net.Addr, auth string, tx uint64) (ok bool, id string) {
	// 1. Check dynamically managed API users first
	if c.DynamicAuth != nil {
		if ok, id := c.DynamicAuth.Authenticate(addr, auth, tx); ok {
			return ok, id
		}
	}
	// 2. Check Bot database next
	if c.BotAuth != nil {
		if ok, id := c.BotAuth.Authenticate(addr, auth, tx); ok {
			return ok, id
		}
	}
	// 3. Fallback to static authenticator if configured
	if c.StaticAuth != nil {
		return c.StaticAuth.Authenticate(addr, auth, tx)
	}
	return false, ""
}
