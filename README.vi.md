# stalecopy

**Tìm mã cũ chưa vá nằm trong dự án của bạn, chỉ rõ thiếu bản vá nào và cách vá.**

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
| Domain của chính bạn sau Cloudflare (lệnh riêng) | Đường đi vòng qua tường lửa | Máy gốc trả lời trực tiếp |

**Dành cho ai?** Lập trình viên và nhóm nhỏ muốn biết cần cập nhật gì. Công ty cần trả lời "trong 200 repo của mình, repo nào còn lỗi này?". Người đi gửi bản vá cho dự án mở.

**Không phải là gì.** Không phải công cụ pentest: không tấn công, không có mã khai thác. Không tìm được lỗi chưa ai biết. Không tự sửa file của bạn, chỉ in cách vá để bạn quyết định. Không thấy gì không có nghĩa là an toàn.

## Chạy: chọn hệ điều hành của bạn

**Không có port, không có trang web.** Đây là một lệnh: in báo cáo rồi kết thúc. Lần đầu tải khoảng 110 commit vá nhỏ từ github.com, các lần sau dùng lại.

### Windows

Có Docker Desktop, mở **PowerShell**:

```powershell
cd C:\work\my-project
docker run --rm -v "${PWD}:/src:ro" -v stalecopy-sigs:/sigs dphphuc/stalecopy:0.4.0
```

Không có Docker:

```powershell
Invoke-WebRequest https://github.com/Phuc1/stalecopy/releases/download/v0.4.0/stalecopy_windows_amd64.exe -OutFile stalecopy.exe
(Get-FileHash .\stalecopy.exe).Hash      # so với SHA256SUMS ở trang release
.\stalecopy.exe scan C:\work\my-project
echo $LASTEXITCODE
```

Trong cmd.exe thì viết `%cd%` thay cho `${PWD}`. File exe chưa được ký bằng chứng chỉ Windows nên SmartScreen có thể hỏi, máy công ty có thể chặn. Khi đó hãy dùng Docker.

### macOS

Có Docker Desktop, mở **Terminal**:

```bash
cd ~/my-project
docker run --rm -v "${PWD}:/src:ro" -v stalecopy-sigs:/sigs dphphuc/stalecopy:0.4.0
```

Không có Docker (máy Apple silicon; máy Intel thì đổi thành `amd64`):

```bash
curl -fL -o stalecopy https://github.com/Phuc1/stalecopy/releases/download/v0.4.0/stalecopy_darwin_arm64
shasum -a 256 stalecopy
chmod +x stalecopy
./stalecopy scan ~/my-project ; echo "exit code $?"
```

Nếu tải bằng trình duyệt thì macOS sẽ chặn vì chưa notarize: `xattr -d com.apple.quarantine stalecopy`.

### Linux và WSL

Có Docker:

```bash
cd ~/my-project
docker run --rm -v "${PWD}:/src:ro" -v stalecopy-sigs:/sigs dphphuc/stalecopy:0.4.0
```

Không có Docker (máy ARM thì đổi thành `arm64`):

```bash
curl -fL -o stalecopy https://github.com/Phuc1/stalecopy/releases/download/v0.4.0/stalecopy_linux_amd64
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
