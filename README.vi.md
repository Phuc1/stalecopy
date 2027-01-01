# stalecopy

**Tìm mã cũ chưa vá trong dự án và chỉ cách vá. Nếu đã bị tấn công, tìm thứ kẻ tấn công để lại và mật khẩu nào đã lọt ra ngoài.**

[English](README.md) · [Cách hoạt động](docs/HOW-IT-WORKS.md) · [Kết quả đo](docs/VALIDATION.md) · [Thay đổi](CHANGELOG.md) · [Đóng góp](CONTRIBUTING.md)

## Giải quyết vấn đề gì?

Nhiều dự án chép thẳng thư viện vào mã nguồn của mình: zlib, libpng, stb, cJSON, Mbed TLS, DOMPurify. Khi bản gốc vá lỗ hổng, bản chép bị quên. Không có lock file nào ghi lại bản chép đó nên đa số công cụ quét không thấy, còn kẻ tấn công thì đọc được bản vá công khai và đi tìm nơi chưa vá.

stalecopy lấy **commit vá lỗi** của lỗ hổng đã công bố, rồi tìm chỗ vẫn còn mã cũ mà chưa có bản vá.

## Quét cái gì, tìm cái gì?

Bạn đưa vào **một thư mục mã nguồn hoặc thư mục chương trình đã publish**. Công cụ chỉ đọc, không sửa, không chạy và không tải file của bạn lên đâu.

| Đọc | Tìm | Ví dụ |
|---|---|---|
| Mã nguồn C, C++, C#, Java, JavaScript, Python, Go, Rust, PHP, Ruby | Bản chép thiếu một trong 112 bản vá. Hiện chủ yếu là C, C++, JavaScript, có ít Python và C#; ngôn ngữ khác thì tự thêm bản vá | `MISSING_FIX CVE-2022-37434 deps/zlib/inflate.c:767` |
| Lock file và chương trình: npm, yarn, pnpm, Python, .NET, Maven, Gradle, jar, Go, Rust, PHP, Ruby | Gói có lỗ hổng đã biết, .NET hết hỗ trợ | .NET 8.0.20 dính CVE-2025-55315 |
| File nginx, HAProxy | Cấu hình hở | Khách tự giả được địa chỉ IP |
| File model, file MCP, máy chủ AI | File chạy mã khi nạp, máy chủ không ghim phiên bản | `ai-pickle-runs-code model.pkl` |
| Máy chủ web, ổ đĩa hoặc bản xuất Kubernetes sau khi bị tấn công (`hunt`) | Webshell, chương trình đội lốt hoặc bị sửa, file bị mã hóa, tác vụ lạ | `hunt-signature-broken bin/System.Helper.dll` |
| Log truy cập và log đăng nhập (`logs`) | Mật khẩu bị lộ, đọc dữ liệu hàng loạt, những thứ tường lửa cho qua | `logs-password-known` |
| Domain của chính bạn sau Cloudflare (lệnh riêng) | Đường đi vòng qua tường lửa | Máy gốc trả lời trực tiếp |

**Dành cho ai?** Lập trình viên và nhóm nhỏ muốn biết cần cập nhật gì. Công ty cần trả lời "trong 200 repo của mình, repo nào còn lỗi này?". Người đi gửi bản vá cho dự án mở.

**Không phải là gì.** Không phải công cụ pentest: không tấn công, không có mã khai thác. Không tìm được lỗi chưa ai biết. Không tự sửa file của bạn, chỉ in cách vá để bạn quyết định. Riêng `quarantine` có dời file, và luôn hỏi từng file. Không thấy gì không có nghĩa là an toàn.

## Chạy: chọn hệ điều hành của bạn

**Không có port, không có trang web.** Đây là một lệnh: in báo cáo rồi kết thúc. Lần đầu tải khoảng 110 commit vá nhỏ từ github.com, các lần sau dùng lại.

### Windows

Có Docker Desktop, mở **PowerShell**:

```powershell
cd C:\work\my-project
docker run --rm -v "${PWD}:/src:ro" -v stalecopy-sigs:/sigs dphphuc/stalecopy:0.5.0
```

Không có Docker:

```powershell
Invoke-WebRequest https://github.com/Phuc1/stalecopy/releases/download/v0.5.0/stalecopy_windows_amd64.exe -OutFile stalecopy.exe
(Get-FileHash .\stalecopy.exe).Hash      # so với SHA256SUMS ở trang release
.\stalecopy.exe scan C:\work\my-project
echo $LASTEXITCODE
```

Trong cmd.exe thì viết `%cd%` thay cho `${PWD}`. File exe chưa được ký bằng chứng chỉ Windows nên SmartScreen có thể hỏi, máy công ty có thể chặn. Khi đó hãy dùng Docker.

### macOS

Có Docker Desktop, mở **Terminal**:

```bash
cd ~/my-project
docker run --rm -v "${PWD}:/src:ro" -v stalecopy-sigs:/sigs dphphuc/stalecopy:0.5.0
```

Không có Docker (máy Apple silicon; máy Intel thì đổi thành `amd64`):

```bash
curl -fL -o stalecopy https://github.com/Phuc1/stalecopy/releases/download/v0.5.0/stalecopy_darwin_arm64
shasum -a 256 stalecopy
chmod +x stalecopy
./stalecopy scan ~/my-project ; echo "exit code $?"
```

Nếu tải bằng trình duyệt thì macOS sẽ chặn vì chưa notarize: `xattr -d com.apple.quarantine stalecopy`.

### Linux và WSL

Có Docker:

```bash
cd ~/my-project
docker run --rm -v "${PWD}:/src:ro" -v stalecopy-sigs:/sigs dphphuc/stalecopy:0.5.0
```

Không có Docker (máy ARM thì đổi thành `arm64`):

```bash
curl -fL -o stalecopy https://github.com/Phuc1/stalecopy/releases/download/v0.5.0/stalecopy_linux_amd64
sha256sum stalecopy
chmod +x stalecopy
./stalecopy scan ~/my-project ; echo "exit code $?"
./stalecopy host             # kiểm thêm các gói của máy này
```

### Các lệnh

Viết sau tên image hoặc sau tên chương trình:

| Lệnh | Việc | Mạng |
|---|---|---|
| `scan` | Cả bốn phần dưới đây trong một báo cáo (mặc định với Docker) | github.com lần đầu, osv.dev |
| `tree` | Mã nguồn chép | github.com lần đầu |
| `deps` | Gói thư viện và .NET | osv.dev |
| `config` | nginx, HAProxy | Không |
| `ai` | File model, MCP, máy chủ AI | Không |
| `host` | Gói của máy: Debian, Ubuntu, Alpine, Rocky, AlmaLinux và .NET runtime | osv.dev |
| `edge` | Domain của bạn sau Cloudflare | Trang của bạn |
| `hunt` | Dấu vết tấn công trong thư mục, ổ đĩa gắn ngoài hoặc bản xuất Kubernetes | Không |
| `baseline`, `compare` | Ghi nhớ thư mục sạch, sau đó chỉ ra mọi khác biệt | Không |
| `logs` | Mật khẩu bị lộ và đọc dữ liệu hàng loạt trong log | Không; với `-cdn cloudflare` thì tải danh sách IP của họ |
| `quarantine`, `restore` | Cách ly file sau khi bạn đồng ý, trả lại khi cần | Không |
| `pull` | Chỉ tải bản vá, cho máy không có mạng | github.com |

Tùy chọn hay dùng: `-format json`, `-format sarif`, `-o FILE`, `-fail-on never`, viết trước đường dẫn.

Mã thoát `0`: không thấy gì. `1`: có phát hiện. `2`: có phần chưa kiểm được, xem mục `NOT CHECKED`.

## Tìm thấy rồi thì vá thế nào?

```console
MISSING_FIX  CVE-2022-37434     deps/zlib/inflate.c:767
              fix: update the library, or save https://github.com/madler/zlib/commit/eff308af425b.patch as fix.patch
                   and run: git apply --directory=deps/zlib --include=deps/zlib/inflate.c fix.patch
```

1. **Tốt nhất:** thay cả bản chép bằng bản mới nhất của thư viện.
2. **Nhanh:** lưu link thành `fix.patch` rồi chạy lệnh được in ra, trong thư mục dự án. Mã khác quá nhiều thì `git apply` từ chối, không vá bừa.
3. Build, chạy test rồi quét lại. Dòng đó phải biến mất (`-all` sẽ hiện `FIXED`).

Đã thử trên bản chép thật: zlib trong libgit2 1.5.0 và cJSON trong civetweb.

**Một phát hiện chưa phải là lỗ hổng khai thác được.** Mã có thể không được dùng. Trước khi báo cho dự án khác, hãy kiểm tra nó có được biên dịch và kẻ tấn công có chạm tới được không.

## Đã bị tấn công, hoặc đang nghi ngờ? Bắt đầu ở đây

Kẻ tấn công bây giờ giấu rất kỹ: mã nằm trong DLL mang tên Microsoft, trang web bị mã hóa tự giải nén trong bộ nhớ, hoặc dùng mật khẩu thật thay vì lỗ hổng. **stalecopy không cố giải mã.** Nó hỏi những câu mà giấu kỹ đến đâu cũng không trả lời được:

| Chỗ giấu | Câu hỏi | Lệnh |
|---|---|---|
| Mã nhét vào DLL, EXE có chữ ký | Nội dung còn khớp chữ ký của chính nó không? | `hunt` |
| `svchost.exe`, `WmiPrvSE.exe` giả tên | Có nằm đúng chỗ của Windows không? | `hunt` |
| Trang web bị nén hoặc mã hóa | Sao nó tự giải nén rồi chạy, sao lại nằm trong thư mục upload? | `hunt` |
| Thư viện Linux bị sửa, `ld.so.preload` | Có giống file mà gói đã cài không? | `hunt` |
| Thứ chưa ai biết | **Lúc thư mục còn sạch, nó có ở đó không?** | `baseline`, `compare` |
| Kubernetes: quyền admin mới, pod chiếm node | Ai đang được làm mọi thứ? | `hunt` trên bản xuất |
| Tài liệu bị mã hóa | Có nhiều file không còn mở đầu đúng loại không? | `hunt` |
| Mật khẩu đúng nhưng bị đánh cắp | Sao tài khoản này tới từ sáu nước, hoặc đọc 500 hồ sơ một giờ? | `logs` |

```bash
# 1. Tìm. Chạy trên máy đó, hoặc tốt hơn: gắn ổ đĩa của nó sang máy sạch.
stalecopy hunt -lang vi /var/www
stalecopy hunt -format json -o report.json /var/www

# 2. So với bản phát hành đã deploy. Cách này thấy cả thứ chưa có luật nào biết.
stalecopy compare -to ./clean-release -ignore Upload,logs /var/www

# 3. Đọc log: IIS, nginx, Apache, Cloudflare (JSON từng dòng), đăng nhập Microsoft Entra (CSV)
stalecopy logs -lang vi -cdn cloudflare access.log InteractiveSignIns.csv

# 4. Xử lý. Hỏi từng file, giữ bản sao kèm giờ và mã băm, trả lại được.
stalecopy quarantine -case ../evidence report.json
stalecopy restore    -case ../evidence 1

# Kubernetes
kubectl get pods,ds,deploy,sts,cronjobs,clusterrolebindings,rolebindings,mutatingwebhookconfigurations -A -o json > k8s.json
stalecopy hunt k8s.json
```

**Sao tường lửa không chặn?** Vì đăng nhập bằng mật khẩu thật là đăng nhập đúng. WAF xét từng request, mà request nào cũng hợp lệ. Thứ chặn được là: MFA chống lừa đảo (passkey), chỉ cho đăng nhập từ thiết bị đã đăng ký, phiên gắn với thiết bị, và giới hạn lượng dữ liệu một tài khoản được đọc. `logs` giúp phát hiện sau đó; còn lớp chặn phải nằm ở chỗ đăng nhập và trong chương trình. Xem thêm: [docs/ATTACKED.md](docs/ATTACKED.md).

**Không thấy gì chưa phải là sạch.** `hunt` không thấy mã chỉ sống trong bộ nhớ, driver, firmware, và không thay được EDR hay đơn vị ứng cứu sự cố.

## Lỗ hổng mới thì sao?

| Loại | Khi nào thấy? |
|---|---|
| Lỗ hổng mới trong gói (`deps`, `host`) | Ngay khi osv.dev có dữ liệu, vì lần chạy nào cũng hỏi lại |
| Bản vá mới của thư viện hay bị chép (`tree`) | Khi đã vào danh sách. Muốn có ngay trong ngày: `stalecopy pull -sigs fixes CVE-2027-12345` rồi `stalecopy tree -sigs fixes .` |
| Danh sách có sẵn | Mỗi tuần một job hỏi osv.dev xem còn thiếu bản vá nào; người đọc từng commit, thử hai chiều, rồi đưa vào bản phát hành sau |
| Lỗi chưa ai biết | Không bao giờ. Việc đó cần fuzzing, đọc mã và pentest |

**Danh sách chưa đầy đủ.** Ngày 1/1/2027, osv.dev biết thêm 58 lỗ hổng của các thư viện trong danh sách, phần lớn là libexpat, và nhiều mục không ghi commit vá. Cần người tìm đúng commit; đây là cách đóng góp dễ nhất.

## Máy yếu có chạy nổi không? Có cần API AI không?

Chạy nổi, và không cần. Công cụ chỉ so chữ, bên trong không có mô hình AI. Đo ngày 1/1/2027 với 112 bản vá, một nhân CPU:

| Dự án | File mã nguồn | Thời gian | RAM |
|---|---|---|---|
| raylib | 379 | 2,0 giây | 39 MB |
| Mastodon | 4.292 | 1,6 giây | 18 MB |
| FFmpeg | 4.914 | 2,0 giây | 24 MB |
| Godot (432 MB) | 9.257 | 5,3 giây | 58 MB |

Godot cũng chạy xong trong container giới hạn 1 CPU và 256 MB. Muốn tự giới hạn: `--cpus 1 --memory 256m`.

**AI là tùy chọn, dùng sau khi quét**, để trả lời câu "kẻ tấn công có chạm tới chỗ này không?". Công cụ không chứa API key và không gửi gì cho dịch vụ AI. Xuất báo cáo bằng `-format json -o report.json` rồi đưa cho trợ lý bạn đang dùng (Claude, ChatGPT, Gemini hoặc agent đọc được repo):

> Đây là báo cáo của stalecopy. Với mỗi MISSING_FIX: file này có được biên dịch trong dự án không, dữ liệu nào đi tới dòng đó, người ngoài có điều khiển được dữ liệu ấy không? Trích đúng dòng mã làm bằng chứng. Không tới được thì ghi "không tới được", không chắc thì ghi "chưa rõ".

Hãy tự kiểm lại câu trả lời, và không đưa lên mạng mã nguồn mà công ty không cho phép. Nối thẳng API bằng key của bạn nằm trong kế hoạch.

## Giấy phép và đóng góp

[Apache-2.0](LICENSE): ai cũng được dùng, sửa và bán, kể cả công ty; người đóng góp trao luôn quyền bằng sáng chế đi kèm mã của họ. Cách tham gia: [CONTRIBUTING.md](CONTRIBUTING.md). Chi tiết đầy đủ về tùy chọn, giới hạn và kế hoạch nằm trong [README tiếng Anh](README.md).

Lỗi bảo mật của chính stalecopy: [báo kín tại đây](https://github.com/Phuc1/stalecopy/security/advisories/new), đừng mở issue công khai.
