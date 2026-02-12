package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"log"
	"net/url"
	"os"
	"strings"
	"sync" // 信号機のために追加
	"time"

	"path/filepath"
    "runtime"

	mrand "math/rand"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/app"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/storage"
	"fyne.io/fyne/v2/widget"
	"github.com/gorilla/websocket"
)

// 設定
var serverAddr = "140.245.85.228:8080"
const (
	PrefixText = "TXT:"
	PrefixFile = "FIL:"
)

// グローバル変数
var (
	c            *websocket.Conn
	socketMu     sync.Mutex // 通信用の信号機
	privKey      *ecdh.PrivateKey
	pubKey       *ecdh.PublicKey
	sharedSecret []byte
	myPubKeyHex  string
	userName     string // ★これを追加！（自分の名前を保存する変数）
	
	// GUI部品
	historyBox *fyne.Container
	scroll     *container.Scroll
	statusLbl  *widget.Label
	sendBtn    *widget.Button
	fileBtn    *widget.Button
	inputEntry *widget.Entry
	window     fyne.Window
)

func main() {
    mrand.Seed(time.Now().UnixNano())

	defaultName := "User"
    if runtime.GOOS == "android" {
        // Android-123 のようにランダムな数字3桁をつける
        defaultName = fmt.Sprintf("Android-%03d", mrand.Intn(1000))
    } else {
        // PCの場合も User-123 にしておくとテストが楽です
        defaultName = fmt.Sprintf("User-%03d", mrand.Intn(1000))
    }

    name := flag.String("name", defaultName, "Your name")
    
    flag.Parse()
    userName = *name

	// 1. GUIの初期化
	a := app.New()
	window = a.NewWindow("Secure Chat - " + *name)
	window.Resize(fyne.NewSize(400, 600))

	historyBox = container.NewVBox()
	scroll = container.NewScroll(historyBox)
	
	statusLbl = widget.NewLabel("ステータス: 未接続")
	inputEntry = widget.NewEntry()
	inputEntry.PlaceHolder = "メッセージを入力..."
	
	sendBtn = widget.NewButton("送信", func() {
		sendMessage(inputEntry.Text)
		inputEntry.SetText("")
	})
	
	fileBtn = widget.NewButton("画像送信", func() {
		openFileDialog()
	})

	inputEntry.OnSubmitted = func(text string) {
		sendMessage(text)
		inputEntry.SetText("")
	}

	bottomBox := container.NewBorder(nil, nil, fileBtn, sendBtn, inputEntry)
	content := container.NewBorder(statusLbl, bottomBox, nil, nil, scroll)
	window.SetContent(content)

	// 2. 鍵生成
	var err error
	privKey, err = ecdh.P256().GenerateKey(rand.Reader)
	if err != nil { log.Fatal(err) }
	pubKey = privKey.PublicKey()
	myPubKeyHex = hex.EncodeToString(pubKey.Bytes())

	// 3. 接続処理開始
	go connectAndListen()

	window.ShowAndRun()
}

func connectAndListen() {
	u := url.URL{Scheme: "ws", Host: serverAddr, Path: "/ws"}
	
	for {
		conn, _, err := websocket.DefaultDialer.Dial(u.String(), nil)
		if err == nil {
			c = conn
			setStatus("サーバーに接続しました。相手を待っています...")
			break
		}
		setStatus("接続失敗... 3秒後に再試行")
		time.Sleep(3 * time.Second)
	}
	defer c.Close()

	// 定期的に鍵を送る
	go func() {
		ticker := time.NewTicker(2 * time.Second)
		defer ticker.Stop()
		sendKey()
		for range ticker.C {
			if sharedSecret == nil {
				sendKey()
			}
		}
	}()

	for {
		_, message, err := c.ReadMessage()
		if err != nil {
			setStatus("切断されました")
			return
		}
		handleMessage(string(message))
	}
}

// 安全にメッセージを送るための関数（信号機付き）
func sendSafe(msgType int, data []byte) {
	socketMu.Lock()         // 信号：赤（他の送信を待たせる）
	defer socketMu.Unlock() // 関数が終わったら青にする
	if c != nil {
		c.WriteMessage(msgType, data)
	}
}

func sendKey() {
	sendSafe(websocket.TextMessage, []byte("KEY:"+myPubKeyHex))
}

func handleMessage(msgStr string) {
	if strings.Contains(msgStr, myPubKeyHex) { return }

	if strings.HasPrefix(msgStr, "KEY:") {
		// 相手から鍵が来たら挨拶を返す
		sendKey()

		if sharedSecret != nil { return }
		
		peerHex := strings.TrimPrefix(msgStr, "KEY:")
		peerBytes, _ := hex.DecodeString(peerHex)
		peerKey, err := ecdh.P256().NewPublicKey(peerBytes)
		if err != nil { return }

		secret, _ := privKey.ECDH(peerKey)
		h := sha256.Sum256(secret)
		sharedSecret = h[:]
		setStatus("✅ 暗号化トンネル確立！")
		return
	}

	if sharedSecret != nil {
		decrypted, err := decrypt(sharedSecret, msgStr)
		if err == nil {


			if strings.HasPrefix(decrypted, PrefixText) {
                // "TXT:Alice:こんにちは" → "Alice:こんにちは"
                content := strings.TrimPrefix(decrypted, PrefixText)
                
                // 名前と本文に分ける
                parts := strings.SplitN(content, ":", 2)
                if len(parts) < 2 { return }
                senderName := parts[0]
                messageBody := parts[1]

                // 自分じゃなければ表示
                if senderName != userName {
                    addMessage(senderName + ": " + messageBody)
                }

            // 2. ファイルの場合
            } else if strings.HasPrefix(decrypted, PrefixFile) {
                // "FIL:Alice:cat.png|Base64..." → "Alice:cat.png|Base64..."
                content := strings.TrimPrefix(decrypted, PrefixFile)
                
                // 名前とデータ部分に分ける
                parts := strings.SplitN(content, ":", 2)
                if len(parts) < 2 { return }
                senderName := parts[0]
                fileBody := parts[1] // "cat.png|Base64..."

                // ★重要: 送信者が自分なら保存しない！
                if senderName == userName {
                    return 
                }

                // 自分以外なら保存処理へ（ヘッダーを除去したデータを渡す）
                saveFile(fileBody)
            }
        }
    }
}

func sendMessage(text string) {
	if text == "" || c == nil || sharedSecret == nil { return }
	
	payload := PrefixText + userName + ":" + text
	encrypted, _ := encrypt(sharedSecret, payload)
	sendSafe(websocket.TextMessage, []byte(encrypted))
	addMessage("自分: " + text)
}

func openFileDialog() {
	if sharedSecret == nil { return }
	
	fd := dialog.NewFileOpen(func(reader fyne.URIReadCloser, err error) {
		if err != nil || reader == nil { return }
		defer reader.Close()

		data, _ := io.ReadAll(reader)
		if len(data) > 10*1024*1024 {
			dialog.ShowError(fmt.Errorf("ファイルが大きすぎます"), window)
			return
		}

		fileName := reader.URI().Name()
		encoded := base64.StdEncoding.EncodeToString(data)
		payload := fmt.Sprintf("%s%s:%s|%s", PrefixFile, userName, fileName, encoded)
		
		encrypted, _ := encrypt(sharedSecret, payload)
		sendSafe(websocket.TextMessage, []byte(encrypted))
		addMessage("📁 ファイル送信: " + fileName)
	}, window)
	
	fd.SetFilter(storage.NewExtensionFileFilter([]string{".png", ".jpg", ".jpeg", ".gif"}))
	fd.Show()
}

func saveFile(content string) {
	parts := strings.SplitN(content, "|", 2)
	if len(parts) != 2 { return }

	fileName := parts[0]
	fileData, err := base64.StdEncoding.DecodeString(parts[1])
	if err != nil { return }

	// 保存先のフォルダを決める
	var saveDir string
	if runtime.GOOS == "android" {
		// Androidの標準的なダウンロードフォルダ
		saveDir = "/storage/emulated/0/Download"
	} else {
		// Windows/Mac/Linuxのダウンロードフォルダ
		home, _ := os.UserHomeDir()
		saveDir = filepath.Join(home, "Downloads")
	}

	// フォルダが存在しない場合は作成（念のため）
	os.MkdirAll(saveDir, 0755)

	// ファイル名を決定（名前が重複しないようにタイムスタンプをつける）
	saveName := fmt.Sprintf("%s/received_%d_%s", saveDir, time.Now().Unix(), fileName)

	// 書き込み実行
	err = os.WriteFile(saveName, fileData, 0644)
	if err != nil {
		// 書き込みに失敗した場合（権限エラーなど）
		addMessage("❌ 保存失敗: " + err.Error())
		return
	}

	addMessage("📁 ダウンロードに保存しました: " + fileName)
}

// 画面更新ヘルパー（スレッドセーフ化を試みる）
func addMessage(msg string) {
	// 本来はMainThreadで実行すべきだが、簡易実装のためリフレッシュで対応
	historyBox.Add(widget.NewLabel(msg))
	historyBox.Refresh()
	scroll.ScrollToBottom()
}

func setStatus(msg string) {
	statusLbl.SetText("ステータス: " + msg)
	statusLbl.Refresh()
}

// --- 暗号化・復号処理 ---
func encrypt(key []byte, plaintext string) (string, error) {
	block, err := aes.NewCipher(key)
	if err != nil { return "", err }
	aesGCM, err := cipher.NewGCM(block)
	if err != nil { return "", err }
	nonce := make([]byte, aesGCM.NonceSize())
	io.ReadFull(rand.Reader, nonce)
	ciphertext := aesGCM.Seal(nonce, nonce, []byte(plaintext), nil)
	return base64.StdEncoding.EncodeToString(ciphertext), nil
}

func decrypt(key []byte, cryptoText string) (string, error) {
	data, err := base64.StdEncoding.DecodeString(cryptoText)
	if err != nil { return "", err }
	block, err := aes.NewCipher(key)
	if err != nil { return "", err }
	aesGCM, err := cipher.NewGCM(block)
	if err != nil { return "", err }
	nonceSize := aesGCM.NonceSize()
	if len(data) < nonceSize { return "", fmt.Errorf("short") }
	nonce, ciphertext := data[:nonceSize], data[nonceSize:]
	
	plaintext, err := aesGCM.Open(nil, nonce, ciphertext, nil)
	if err != nil { return "", err }
	return string(plaintext), nil
}