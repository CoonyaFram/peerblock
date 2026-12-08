# PeerBlock for Windows 11 x64

PeerBlock は、指定した IP アドレスのリストに従って通信を遮断する Windows アプリです。このブランチでは従来の画面、リスト、履歴を引き継ぎ、Windows Filtering Platform（WFP）ドライバーとデスクトップアプリを Windows 11 x64 に合わせて改修しています。

**現在配布している ZIP は検証用です。** ドライバーの配布用 Microsoft 署名と Windows 11 での実機試験が残っています。現行の ZIP では標準のセキュリティ設定の Windows 11 で通信を遮断できません。インストールスクリプトは未署名パッケージを検出して停止します。

## 開発ビルドの入手

[Windows 11 x64 のビルド一覧](https://github.com/CoonyaFram/peerblock/actions/workflows/windows11.yml?query=branch%3Awindows11-x64) で成功した実行を開き、ページ下部の **Artifacts** から **PeerBlock-Windows11-x64-development** をダウンロードします。ダウンロードには GitHub へのサインインが必要です。保存期限を過ぎた場合は同じワークフローを再実行できます。

ZIP には `peerblock.exe`、`driver\pbfilter.sys`、インストール情報の `pbfilter.inf`、ファイル整合性を記録するカタログ `pbfilter.cat`、管理スクリプト、ライセンスが入ります。アプリとドライバーは同じビルドで揃えてください。

## 署名済み版の利用手順

以下は Microsoft 署名を受けたパッケージを用意できたときの手順です。動作対象は Intel・AMD の x64 版 Windows 11 です。管理者権限と、Windows の Base Filtering Engine（BFE）サービスが必要です。セキュアブートとメモリ整合性は有効のまま使います。

1. 旧版を利用中ならトレイの **Exit** で終了し、旧フォルダーの `peerblock.conf`、`peerblock.conf.bak`、`lists`、`history.db` と外部に置いたリストをバックアップします。
2. ZIP を管理者だけが書き込めるフォルダー（例 `C:\Program Files\PeerBlock`）に展開します。移行する場合は、バックアップした設定・リスト・履歴をこのフォルダーにコピーします。
3. 管理者 PowerShell で展開先に移動し、`.\Manage-Driver.ps1 Install` を実行します。再起動を求められた場合は Windows を再起動します。
4. `peerblock.exe` を起動します。初回は案内に従ってリストを選びます。既存の設定を使う場合も、リスト、遮断件数、HTTP 許可の設定を確認してください。**Driver Error** が表示された場合はフィルタリングが動いていません。
5. トレイの **Exit** でアプリを終了すると遮断も終了します。削除するには、終了後に同じフォルダーの管理者 PowerShell から `.\Manage-Driver.ps1 Uninstall` を実行します。必要なデータを退避してからフォルダーを削除します。

## 既知の制約と検証範囲

- リストの判定対象は IPv4 です。6to4 と Teredo は埋め込まれた IPv4 アドレスを照合します。通常の IPv6 通信は IPv4 リストによる遮断の対象外です。Arm 版 Windows 向けのドライバーは同梱していません。
- 設定と履歴は従来どおり実行ファイルと同じフォルダーに保存します。一部の旧リストや旧版更新サーバーの利用可否は配布元に依存します。このブランチのビルドは上記の GitHub Actions から取得してください。
- GitHub Actions は Windows Server 2022 で x64 アプリとドライバーをビルドします。回帰試験では判定境界・許可優先・ポート例外、リスト形式・破損入力、WFP の送受信ルール登録とロールバック、サービスの起動失敗時の後始末を検査します。パッケージでは実行ファイルの保護属性と未署名ドライバーのインストール拒否を検査します。
- Windows 11 Arm64 のランナーでは、同じ ZIP の x64 アプリをエミュレーションで起動し、ドライバー不在時の表示と終了、設定復元、二重起動、Per-Monitor V2 の DPI 設定を検査します。WFP とサービスの試験も Windows 11 上で実行します。
- Windows 11 での署名済みドライバーの導入・削除、実通信の遮断と許可、再起動・スリープ復帰、高 DPI モニター間の移動、長時間の CPU・メモリ使用量は実機検証が残っています。

## ソースからビルド

Git の履歴を含めて `windows11-x64` ブランチを取得します。Windows に Visual Studio 2022 の「C++ によるデスクトップ開発」、MSVC v143 x64、Windows SDK と Windows Driver Kit の **10.0.26100.0**、対応する WDK の Visual Studio 拡張を用意します。`git`、`msbuild`、`vcpkg`、テスト用の `cmake` を Developer PowerShell から実行できるようにしてください。

```powershell
git clone --branch windows11-x64 https://github.com/CoonyaFram/peerblock.git
cd peerblock
.\build\windows\windows11.ps1
cmake -S tests -B artifacts/tests -A x64
cmake --build artifacts/tests --config Release
ctest --test-dir artifacts/tests -C Release --output-on-failure
```

出力先は `artifacts\windows11-x64` です。ビルドスクリプトは vcpkg の固定バージョンから curl、SQLite、zlib を取得し、WDK の InfVerif と Inf2Cat でドライバーパッケージを作成します。WFP とサービスの回帰試験は管理者権限のテスト環境で実行してください。リストと判定ロジックのテストは Linux でも `cmake -S tests -B out && cmake --build out && ctest --test-dir out --output-on-failure` で実行できます。
