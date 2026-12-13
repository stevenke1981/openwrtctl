# openwrtctl

`openwrtctl` 透過 SSH 或 ubus HTTP API，在命令列檢視、設定並強化 OpenWrt 路由器。它也能當作
Model Context Protocol（MCP）伺服器執行，讓 AI 助理使用唯讀工具查看路由器。

openwrtctl 是獨立專案，與 OpenWrt 專案沒有隸屬關係，也未獲其背書或支援。OpenWrt 為其所有人之商標。

## 尚未在真實路由器上測試

openwrtctl 的每個部分都只針對模擬路由器（預先寫好的 ubus 回應、假的 `ssh` 程式、127.0.0.1 上的
伺服器），以及 OpenWrt 官方元件的文件與原始碼進行撰寫與測試。**目前沒有在任何真實裝置上跑過。**
不同版本之間的欄位名稱、物件與套件差異，可能在某些地方有誤。確認變更前請先看清楚會改什麼，善用
`--dry-run`，先做好備份，也不要拿你無法實際走到旁邊操作的路由器來試。若有與你的路由器不符之處，
歡迎回報。

## 功能

- 顯示路由器狀態：基本資訊、健康狀況、網路上的裝置、流量、正在監聽的連接埠與誰能連到它們，以及系統日誌。
- 變更設定（UCI、介面、Wi-Fi、防火牆、DHCP、系統）時附帶回復機制：除非有新的連線確認新設定，
  否則路由器會自行還原舊設定。
- 列出、安裝與移除套件、控制服務、儲存與還原設定、檢查新版本，並在安裝新版前做大量檢查。
- 稽核設定中的風險，並修正其中有明確正確答案的項目。
- 供排程器執行一次檢查，也能把變化推送到 webhook。
- 把唯讀指令當作工具提供給 AI 助理（`openwrtctl mcp`）。

## 做不到的事

- 一次只管理一台路由器；多台請各自搭配 `--config` 執行。
- 無法單靠它讓路由器變安全。稽核只列出它看得到的部分；自訂的 nftables include、ipsets 與它不認識的
  套件會標示為「無法判斷」，而不是視為沒問題。
- 使用 HTTP 傳輸時，只能做路由器 rpcd 存取規則允許的事，`exec` 通常會被拒絕，也不能傳入 stdin。
  SSH 則什麼都能做。
- 不保證支援 24.10 以前的 OpenWrt 版本，只能做到恰好可用的程度。
- 沒有對應指令的工作，不會取代 LuCI；不過 `uci` 與 `ubus` 幾乎碰得到所有東西。

## 安裝

Windows、Linux 與 macOS 的現成程式放在
[發行頁面](https://github.com/stevenke1981/openwrtctl/releases/latest)：解壓縮後把 `openwrtctl` 放到 `PATH` 中的資料夾即可。

若要自己編譯：

需要較新的 Rust 穩定版工具鏈（Rust 1.95 以上）。

```
git clone https://github.com/stevenke1981/openwrtctl.git
cd openwrtctl
cargo install --path .
```

支援的路由器：OpenWrt 24.10（`opkg`）與 25.12（`apk`）。

### 直接裝在路由器上

openwrtctl 也可以在路由器上執行，改用路由器自己的 shell 而不經 SSH（`transport = "local"`）。
發行頁面有常見路由器 CPU 的套件：OpenWrt 24.10 用 `.ipk`，25.12 用 `.apk`。先用
`. /etc/openwrt_release; echo $DISTRIB_ARCH` 查出架構，把對應的檔案複製到路由器的 `/tmp`，然後：

```
opkg install /tmp/openwrtctl_VERSION-r1_ARCH.ipk                    # 24.10
apk add --allow-untrusted /tmp/openwrtctl-VERSION-r1_ARCH.apk       # 25.12（套件沒有簽章）
openwrtctl doctor
openwrtctl status
```

套件會安裝 `/etc/openwrtctl/config.toml`，內容是 `transport = "local"`。可能切斷連線的變更只能由你本人確認：
你要先開一條新連線試過，因為路由器連自己證明不了什麼，詳見 [docs/safety.md](docs/safety.md)。這些套件只在
CI 的 OpenWrt root file system 容器（x86_64 與 aarch64）裡安裝、升級與移除過，從未在真實路由器上執行。架構、編譯方式與限制見
[packaging/openwrt/README.md](packaging/openwrt/README.md)。

## 第一次以 SSH 金鑰連線

openwrtctl 會執行系統上的 `ssh` 程式，所以你原有的金鑰、agent、別名與 known_hosts 都能直接使用，
而且 openwrtctl 完全看不到你的密碼。先把公開金鑰放到路由器上一次（LuCI：系統、管理權限、SSH 金鑰，
或 `ssh-copy-id root@192.0.2.1`），並確認 `ssh root@192.0.2.1` 不需輸入密碼就能登入。接著：

```
openwrtctl setup 192.0.2.1   # 先測試連線，成功後才寫入設定
openwrtctl trust             # 顯示主機金鑰，確認後加入信任
openwrtctl doctor            # 檢查設定、ssh 程式、位址、身分、登入與權限
openwrtctl status
```

`setup` 會先測試連線才寫入任何東西，缺少的值會詢問（加上 `--no-input` 時以結束碼 3 回報）。設定檔與各選項
請見 [docs/configuration.md](docs/configuration.md)（英文）。若要改用 ubus HTTP API，請加 `--http`；
密碼會從指令、憑證儲存區、`OPENWRTCTL_PASSWORD` 或提示輸入取得，絕不會寫進設定檔。

`openwrtctl <指令> --help` 會列出該指令的選項。加上 `--json` 可輸出機器可讀的結果。`--yes` 代為回答確認，
`--no-input` 永不詢問（改以結束碼 3 回報）。會變更設定的指令都有 `--dry-run`：只顯示變更內容，不送出任何寫入。

## 範例

```
# 查看
openwrtctl status
openwrtctl health
openwrtctl clients --online
openwrtctl traffic
openwrtctl ports                      # 每個監聽中的服務，誰能連到：路由器本身、區域網路或網際網路
openwrtctl logs --program dropbear --level warn --lines 50

# 設定
openwrtctl uci show wireless          # 金鑰會被遮蔽
openwrtctl net show
openwrtctl wifi show
openwrtctl firewall show
openwrtctl dhcp show
openwrtctl system show
openwrtctl system set --timezone Asia/Taipei --ntp 0.pool.ntp.org
openwrtctl dhcp host add printer aa:bb:cc:dd:ee:ff 192.0.2.50 --dry-run
openwrtctl firewall forward add --name web --proto tcp --port 8080 --to 192.0.2.50:80

# 套件、服務、備份、韌體
openwrtctl pkg list
openwrtctl pkg info dropbear
openwrtctl service list
openwrtctl backup create -o router.tar.gz   # 內含密碼與金鑰，請妥善保管
openwrtctl upgrade check
openwrtctl reboot

# 安全
openwrtctl audit
openwrtctl audit fix --dry-run
openwrtctl alert --no-update
```

上面的選項是設計階段規劃的內容，實際以你這個版本的 `--help` 為準。

## 指令

| 指令 | 功能 |
|---|---|
| `setup` | 寫入設定並測試連線 |
| `doctor` | 檢查設定、位址、身分、登入與權限 |
| `whoami` | 顯示 openwrtctl 目前的連線方式 |
| `trust` | 顯示或重設受信任的 SSH 主機金鑰或 TLS 憑證 |
| `config` | 建立或顯示設定 |
| `ubus` | 列出 ubus 物件或呼叫其中任何一個（寫入需要 `--write` 並經確認） |
| `exec` | 在路由器上執行程式（一律先詢問） |
| `status` | 型號、OpenWrt 版本、開機時間與網際網路連線 |
| `health` | 記憶體、快閃空間、負載、溫度、連線狀態與日誌中的錯誤 |
| `clients` | 網路上的裝置：租約、Wi-Fi 訊號與名稱 |
| `traffic` | 各介面的位元組數與目前速率 |
| `ports` | 正在監聽的服務，以及誰能連到它們 |
| `logs` | 系統日誌，可依程式、等級或文字篩選 |
| `uci` | 讀取或變更任何設定 |
| `net` | 顯示或變更介面、位址與路由 |
| `wifi` | 顯示或變更無線電與無線網路，建立訪客網路 |
| `firewall` | 區域、規則與連接埠轉發 |
| `dhcp` | 位址池、固定租約與本機 DNS 名稱 |
| `system` | 主機名稱、時區與時間伺服器 |
| `pkg` | 列出、搜尋、安裝或移除套件 |
| `service` | 列出、啟動、停止、啟用或停用服務 |
| `backup` | 儲存或還原設定 |
| `upgrade` | 檢查、下載並安裝新的 OpenWrt 版本 |
| `reboot` | 重新啟動路由器並等到它回來 |
| `audit` | 找出有風險的設定並加以修正 |
| `alert` | 檢查健康與安全；把變化推送到 webhook |
| `mcp` | 在 stdio 上執行的 Model Context Protocol 伺服器 |

延伸閱讀（皆為英文）：[docs/safety.md](docs/safety.md)（變更如何套用與還原）、
[docs/audit.md](docs/audit.md)、[docs/alerts.md](docs/alerts.md)（排程檢查）、
[docs/upgrade.md](docs/upgrade.md)、[docs/mcp.md](docs/mcp.md)。

## 回復機制如何避免你把自己鎖在門外

錯誤的網路、防火牆或 Wi-Fi 變更，可能切斷你用來修復它的連線。因此設定只會用同一種方式變更：

1. openwrtctl 先顯示將變更的內容（舊值與新值）並詢問。`--dry-run` 到此為止，完全不送出寫入。
2. 新設定要嘛整組套用，要嘛都不套用。別人已暫存但尚未提交的設定絕不會被動到，遇到時指令會直接拒絕。
3. 路由器上的看門狗會在逾時後（除非變更內容另有指定，預設為 90 秒）還原舊設定，不論你的電腦或連線發生什麼事。
4. 只有在新設定生效之後「重新建立的連線」才算確認。若那條連線不通，就沒有任何東西確認，路由器會自行還原，
   指令以結束碼 8（變更已復原）結束。
5. 確認後會逐一讀回每個選項並比對。「呼叫回傳 0」不會被當成成功。

如果變更會導致你連不上原本的位址，就無法在舊位址上確認；此時指令會說明原因後拒絕，或改由新位址確認。
各項限制（例如等待期間斷電會怎樣）請見 [docs/safety.md](docs/safety.md)。這套機制很新，也沒有在硬體上
測試過：在你親眼於一台能實際走到旁邊操作的路由器上看過它運作之前，請不要完全依賴它。

## AI 助理（MCP）

`openwrtctl mcp` 是在 stdio 上執行的 MCP 伺服器。它只把唯讀的指令當作工具提供，並在拒絕一切寫入的連線上執行。
Wi-Fi 金鑰、密碼與其他機密不會出現在任何結果中。Claude Code、Claude Desktop、Codex 與 Cursor 的設定方式、
工具清單與安全說明，請見 [docs/mcp.md](docs/mcp.md)（英文）。來自路由器的文字（主機名稱、SSID、日誌）都只是資料，
請在用戶端保持工具核准開啟。

## 安全原則

- 會變更路由器或難以復原的指令，會先顯示舊值與新值並詢問。加上 `--no-input` 時以結束碼 3 回報，`--yes` 代為回答。
- 設定只會透過上述回復機制變更。
- MCP 伺服器與不加 `--push` 的 `alert` 絕不寫入路由器。無論指令做了什麼，MCP 的連線都會拒絕寫入。
- 密碼、Wi-Fi 金鑰、私鑰與權杖不會被印出、記錄，也不會放進錯誤訊息或程序參數（程序清單其他人也看得到），
  它們只從 stdin、指令或憑證儲存區讀取。
- 主機名稱、SSID、裝置名稱與日誌內容來自外部，顯示到終端機前都會先跳脫。
- 設定變更後會讀回確認。
- 讀不到的部分會標示為無法讀取並附上原因，絕不當成正常，也不會遮蔽報告的其他部分。
- 備份、還原與韌體升級會等到設定變更確認或復原之後才執行，否則會把沒人確認過的設定存起來或寫進快閃記憶體。
- 移除連線所依賴的套件或停止這類服務（Wi-Fi、DHCP、網路驅動程式、SSH 或網頁伺服器）需要加上 `--force`；
  路由器少了就無法開機的套件則一律不會移除。
- 沒有遙測。openwrtctl 只連到你設定的路由器；`upgrade` 與版本檢查會連到 `downloads.openwrt.org`
  （MCP 伺服器的 `upgrade_check`、`audit` 與 `alert` 工具也是）；只有 `upgrade install --with-packages`
  會連到 `sysupgrade.openwrt.org`，並送出型號、版本，以及你新增與移除的套件名稱；若你要求，才會連到你的 webhook。

## 結束碼

| 狀態 | 意義 |
|---|---|
| 0 | 正常 |
| 1 | 失敗，或結果需要注意（有發現事項、檢查未通過） |
| 2 | 用法錯誤 |
| 3 | 需要輸入但無法詢問（`--no-input`、沒有終端機） |
| 4 | 路由器拒絕登入 |
| 5 | 權限不足 |
| 6 | 無法連到路由器 |
| 7 | 身分改變（SSH 主機金鑰或 TLS 憑證） |
| 8 | 變更已復原（已回復） |

## 開發

```
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

測試使用模擬路由器與 127.0.0.1 上的伺服器，絕不連到真實裝置，也不掃描網路。指令本身不輸出：
`commands::<群組>::<指令>::run` 回傳 `Outcome`，只有 `cli` 會印出。所有操作都經過 `ctx.router`，
每次呼叫都會註明是讀取還是寫入。各套件合併之後，請另外執行 MCP 伺服器被忽略的測試：

```
cargo test -- --ignored mcp
```

## 授權

MIT，見 [LICENSE](LICENSE)。
