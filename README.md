# PeerBlock for Windows 11 x64

PeerBlock は、指定した IP アドレスのリストに従って通信を遮断する Windows アプリです。このブランチでは従来の画面、リスト、履歴を引き継ぎ、Windows Filtering Platform（WFP）ドライバーとデスクトップアプリを Windows 11 x64 に合わせて改修しています。

**現在の ZIP では、ドライバーや管理者権限なしで閲覧モードを使えます。** ドライバーの配布用 Microsoft 署名と Windows 11 での実機試験が残っています。現行の ZIP では標準のセキュリティ設定の Windows 11 で通信を遮断できません。インストールスクリプトは未署名パッケージを検出して停止します。

## 開発ビルドの入手

[Windows 11 x64 のビルド一覧](https://github.com/CoonyaFram/peerblock/actions/workflows/windows11.yml?query=branch%3Awindows11-x64) で成功した実行を開き、ページ下部の **Artifacts** から **PeerBlock-Windows11-x64-development** をダウンロードします。ダウンロードには GitHub へのサインインが必要です。保存期限を過ぎた場合は同じワークフローを再実行できます。

ZIP には `peerblock.exe`、`driver\pbfilter.sys`、インストール情報の `pbfilter.inf`、ファイル整合性を記録するカタログ `pbfilter.cat`、管理スクリプト、ライセンスが入ります。アプリとドライバーは同じビルドで揃えてください。

## ドライバーを入れずに画面を試す

1. ZIP をフォルダーにすべて展開して、`peerblock.exe` をダブルクリックします。ドライバーが未登録なら **PeerBlock Viewer - Filtering inactive** が開きます。PowerShell の操作は不要です。ドライバー登録済みの PC でも、`peerblock.exe --view` で閲覧モードを指定できます。
2. **Try an example block** をクリックすると、説明用 IP `192.0.2.7` への受信判定に該当する二つのリストと範囲が表示されます。**Find in current lists** で現在の設定と見比べたり、項目を右クリックして、その IP だけを許可したときの変化を試したりできます。
3. 自分のリストは **List manager → Add → File** で開きます。**Browse all entries** では IP、リスト名、遮断方向で絞り込めます。実行ファイルと同じフォルダーに既存設定があれば、登録済みファイル・取得済みのリストも読み込みます。**View saved history** は同じフォルダーの `history.db` を読み取り専用で開きます。

閲覧モードでは通信の監視・遮断やリストのダウンロードを行いません。リスト追加、方向の変更、許可の試行、サンプルの読み込みはウィンドウを閉じると破棄されます。元の設定・リスト・履歴は保持されます。通常のフィルタリングを起動するには、次の手順で署名済みドライバーを登録してアプリを開きます。`peerblock.exe --filter` で通常起動を指定した場合、ドライバーが利用できなければエラーで終了します。

## 署名済み版の利用手順

以下は Microsoft 署名を受けたパッケージを用意できたときの手順です。動作対象は Intel・AMD の x64 版 Windows 11 です。管理者権限と、Windows の Base Filtering Engine（BFE）サービスが必要です。セキュアブートとメモリ整合性は有効のまま使います。

1. 旧版を利用中ならトレイの **Exit** で終了し、旧フォルダーの `peerblock.conf`、`peerblock.conf.bak`、`lists`、`history.db` と外部に置いたリストをバックアップします。
2. ZIP を管理者だけが書き込めるフォルダー（例 `C:\Program Files\PeerBlock`）に展開します。移行する場合は、バックアップした設定・リスト・履歴をこのフォルダーにコピーします。
3. 旧版でアプリが起動時に行っていたドライバー登録は、この配布形式では Windows のドライバーストアにインストールする際に一度行います。管理者 PowerShell で展開先に移動し、`.\Manage-Driver.ps1 Install` を実行します。再起動を求められた場合は Windows を再起動します。
4. 以降は `peerblock.exe` を直接起動し、表示された場合は Windows の管理者確認に応答します。初回は案内に従ってリストを選びます。既存の設定を使う場合も、リスト、遮断件数、HTTP 許可の設定を確認してください。**Driver Error** が表示された場合はフィルタリングが動いていません。
5. トレイの **Exit** でアプリを終了すると遮断も終了します。削除するには、終了後に同じフォルダーの管理者 PowerShell から `.\Manage-Driver.ps1 Uninstall` を実行します。必要なデータを退避してからフォルダーを削除します。

## フィルターリストを使う

**List Manager → Add** でファイルか配布 URL を選び、**Description** に後から見分けられる名前を付けます。**Block** または **Allow** を選び、**Direction** を指定します。**Inbound** は外部から開始される接続、**Outbound** は PC から開始する接続、**Both** は両方です。既存設定は **Both** で引き継ぎます。旧版からある既定の 4 リストは、List Manager 上部で方向を変更できます。

| 使いたいリスト | 選び方と注意点 |
|---|---|
| 外部からの攻撃元 | URL 候補の `blocklist_de.ipset` は、Blocklist.de に最近報告された攻撃元を FireHOL が集約したものです。受信を制限したいときは **Inbound** を選びます。[配布ファイル](https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/blocklist_de.ipset) |
| 複数の情報源を集約したリスト | URL 候補の `firehol_level1.netset` は CIDR を含みます。プライベートアドレスや予約範囲も含むため、LAN・VPN の通信に影響する範囲を **Browse all entries** で確認してください。[配布ファイル](https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset) |
| ボットネットへの接続先 | Feodo Tracker は C&C の IPv4 を配布しています。接続を防ぎたい方向は **Outbound** です。配布元の対象範囲、最終更新日、利用条件を確認して登録してください。[Feodo Tracker](https://feodotracker.abuse.ch/blocklist/) |
| その他の公開リスト | FilterLists の **IPs (IPv4)**、**CIDRs (IPv4)**、**IPs (Start-end-range)** が対象です。登録欄には実際のデータを返す URL を貼ります。I-BlockList のダウンロード頻度と購読条件は配布元に従います。[FilterLists](https://filterlists.com/)・[I-BlockList](https://www.iblocklist.com/) |

**Check Updates** で更新できます。HTTPS ではサーバーの証明書とホスト名を検証し、HTTPS で始まる URL は HTTPS へのリダイレクトだけを追跡します。HTTP も利用できます。自動チェックの間隔は設定画面で変更できます。通常のリストは直近の成功から 12 時間を目安に再取得します。取得・展開・形式検証が失敗した場合は前回のファイルを使います。初回取得に失敗したリストは遮断に寄与しません。追加したリストの状態は List Manager の **Status** 列と更新画面で確認できます。

単一 IPv4、CIDR、開始 IP と終了 IP の範囲、PeerGuardian P2P、P2B v1～3、eMule DAT、IPv4 の ipset `hash:ip`・`hash:net` の正の項目を自動判別します。DAT は eMule の標準設定に合わせてレベル 0～126 を採用します。ipset のデータは取得時点のスナップショットとして扱います。空行、コメント、UTF-8 BOM、gzip・ZIP・7-Zip、HTTP の gzip 圧縮に対応します。複数ファイルのアーカイブは各リストを検証します。外部データ 1 件の上限は転送・展開ともに 128 MiB、リストは最大 400 万項目です。範囲を決められない行や空の更新は適用しません。

### 遮断の理由を確認して例外を作る

1. メイン画面または **View History** で遮断行を右クリックし、**Show all matching list entries** を開きます。その時点で一致した各リスト、元の項目名・範囲・方向が表示されます。**Find in current lists** で同じ IP を現在のリストで調べられます。拡張前に記録した履歴には元リストの詳細がありません。
2. 右クリックメニューで **Exclude only this IP from this list** を選ぶと、そのリストに対してその 1 IP だけを除外します。同じ方向を遮断する別のリストがあれば遮断は続きます。**Allow only this IP across all lists** は、該当方向の全リストに対する許可です。**Entire entry** は表示された範囲全体に適用されます。確認画面に対象件数、方向、リストの範囲が表示されます。
3. **List Manager → Browse all entries** では、登録リストをまとめて検索できます。IP を入力すると、その IP を含む CIDR と範囲も表示します。リスト名・項目名の部分一致、状態・方向の絞り込み、**Entry actions** からの例外設定に対応します。範囲のうち 1 IP だけを許可するには、先にその IP で検索します。
4. 例外は設定ファイルに保存されます。履歴から作る例外にはその接続方向が適用されます。統合画面から作る場合は、選択した方向、または元リストの方向が適用されます。解除するときは **Saved exceptions** で該当行を選び、**Entry actions** を押します。リスト更新後も指定した数値範囲が維持されます。ファイルや URL を別のものに変更すると新しいリストとして扱われます。

許可は該当 IP と方向に作用します。既存のポート例外、ローカルアドレスの許可、一時許可も引き継ぎます。従来の履歴メニューにある時間指定の許可や永久許可は双方向です。IP だけでサイトやアプリを識別することはできず、共有サーバーでは別のサービスも影響を受けます。ドメイン・hosts・広告フィルター、汎用 CSV・JSON、ネイティブ IPv6 リストは取り込み対象外です。

## 既知の制約と検証範囲

- リストの判定対象は IPv4 です。6to4 と Teredo は埋め込まれた IPv4 アドレスを照合します。この二つのトンネルによる遮断理由はメイン画面で確認できます。履歴データベースの保存対象は従来から IPv4 接続です。通常の IPv6 通信は IPv4 リストによる遮断の対象外です。Arm 版 Windows 向けのドライバーは同梱していません。
- 設定と履歴は従来どおり実行ファイルと同じフォルダーに保存します。一部の旧リストや旧版更新サーバーの利用可否は配布元に依存します。このブランチのビルドは上記の GitHub Actions から取得してください。アプリとドライバーは同じビルドの組み合わせで使用します。
- GitHub Actions は Windows Server 2022 で x64 アプリとドライバーをビルドします。回帰試験では判定境界・許可優先・ポート例外、リスト形式・破損入力、WFP の送受信ルール登録とロールバック、サービスの起動失敗時の後始末を検査します。更新用のローカル HTTP・HTTPS サーバーで証明書・リダイレクト・破損時の復旧を試験し、実際のダイアログとデータベースで重複リストの表示、例外の範囲、履歴の再読込を検査します。パッケージでは実行ファイルの保護属性と未署名ドライバーのインストール拒否を検査します。
- Windows 11 Arm64 のランナーでは、同じ ZIP の x64 アプリをエミュレーションで起動し、ドライバー不在時の閲覧起動、サンプル・ローカルリスト・保存済み履歴の表示、閲覧終了後の設定・履歴の保全、通常起動でのエラー終了、設定復元、二重起動、Per-Monitor V2 の DPI 設定を検査します。WFP とサービスの試験も Windows 11 上で実行します。
- Windows 11 での署名済みドライバーの導入・削除、実通信の遮断と許可、再起動・スリープ復帰、高 DPI モニター間の移動、長時間の CPU・メモリ使用量は実機検証が残っています。

## ソースからビルド

Git の履歴を含めて `windows11-x64` ブランチを取得します。Windows に Visual Studio 2022 の「C++ によるデスクトップ開発」、MSVC v143 x64、Windows SDK と Windows Driver Kit の **10.0.26100.0**、対応する WDK の Visual Studio 拡張を用意します。`git`、`msbuild`、`vcpkg`、テスト用の `cmake`、Python 3、`openssl` を Developer PowerShell から実行できるようにしてください。

```powershell
git clone --branch windows11-x64 https://github.com/CoonyaFram/peerblock.git
cd peerblock
.\build\windows\windows11.ps1
.\build\windows\test-windows.ps1
```

出力先は `artifacts\windows11-x64` です。ビルドスクリプトは vcpkg の固定バージョンから curl、SQLite、zlib を取得し、WDK の InfVerif と Inf2Cat でドライバーパッケージを作成します。WFP とサービスの回帰試験は管理者権限のテスト環境で実行してください。Linux のテストには CMake、C/C++ コンパイラー、libcurl 7.85 以降と zlib の開発ファイル、Python 3、OpenSSL コマンドを使用します。ローカル HTTP・HTTPS サーバーで更新失敗時の復旧も検査します。実行には `cmake -S tests -B out && cmake --build out && ctest --test-dir out --output-on-failure` を使用します。
