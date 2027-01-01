package respond

import (
	"fmt"
	"io"
	"strings"

	"github.com/Phuc1/stalecopy/internal/issue"
)

type step struct {
	rules  string // prefixes, separated by spaces; empty: always
	en, vi string
}

// The order matters: stop, save, close the way in, clean, watch.
var steps = []step{
	{"hunt- logs-page-", "Cut the network of this machine (VLAN, security group, kubectl cordon plus a deny-all NetworkPolicy). Do not switch it off: memory holds evidence and, with ransomware, sometimes the key.", "Ngắt mạng máy này (VLAN, security group, hoặc kubectl cordon kèm NetworkPolicy chặn hết). Không tắt máy: bộ nhớ còn bằng chứng, và với mã hóa tống tiền có khi còn cả khóa."},
	{"hunt- logs- changed-", "Save evidence before you change anything: a snapshot with memory, the access logs, the sign-in logs. Logs of containers can be gone within an hour.", "Lưu bằng chứng trước khi sửa: snapshot kèm bộ nhớ, log truy cập, log đăng nhập. Log container có thể mất trong vòng một giờ."},
	{"hunt-files-encrypted hunt-ransom-note", "Switch off the share and the backup jobs now, so that encrypted files do not replace good backups. Check one backup on a separate machine.", "Tắt ngay thư mục chia sẻ và lịch sao lưu, để file đã mã hóa không đè lên bản sao lưu tốt. Thử khôi phục một bản sao lưu trên máy tách riêng."},
	{"hunt-web-shell hunt-script hunt-program hunt-handler hunt-code logs-page- changed-", "Move the strange files away with: stalecopy quarantine (asks for each file, keeps a copy, can put it back).", "Cách ly file lạ bằng: stalecopy quarantine (hỏi từng file, giữ bản sao, trả lại được)."},
	{"hunt-web-shell hunt-script logs-page-", "Close the way in: forbid running scripts in upload folders, check the file type on the server, give the web account no right to write into the program folder.", "Bịt đường vào: cấm chạy mã trong thư mục upload, kiểm loại file ở phía máy chủ, không cho tài khoản web ghi vào thư mục chương trình."},
	{"hunt-web-shell hunt-script hunt-program hunt-false hunt-signature hunt-scheduled hunt-library logs-page-", "Treat every secret that this machine could read as known: connection strings, service accounts, everybody who logged on to it. If a domain administrator was among them, the whole domain counts as taken: change krbtgt twice and call in incident responders.", "Coi mọi mật khẩu máy này đọc được là đã lộ: chuỗi kết nối, tài khoản dịch vụ, mọi người từng đăng nhập vào máy. Nếu có Domain Admin trong số đó thì coi cả domain đã mất: đổi krbtgt hai lần và mời đơn vị ứng cứu."},
	{"hunt-library hunt-system hunt-signature hunt-false hunt-scheduled", "Do not trust tools on this machine, they may lie. Mount its disk on a clean one and run the scan there. Build the machine again instead of cleaning it.", "Đừng tin công cụ trên máy này, chúng có thể nói dối. Gắn ổ đĩa sang máy sạch rồi quét. Nên dựng lại máy mới thay vì dọn."},
	{"hunt-kube", "Revoke the tokens of the service accounts, rotate the kubeconfigs, and read the audit log for create, patch and exec by accounts that you do not know.", "Thu hồi token của service account, đổi kubeconfig, và đọc audit log tìm lệnh create, patch, exec của tài khoản lạ."},
	{"logs-password-known logs-attacker-signed-in logs-token", "A stolen password passes every firewall, because the login is correct. First revoke sessions and tokens, then change passwords from a clean computer, then check second factors, mail rules and app consents that the attacker may have added.", "Mật khẩu thật thì tường lửa nào cũng cho qua, vì đăng nhập hoàn toàn đúng. Thu hồi phiên và token trước, rồi mới đổi mật khẩu từ máy sạch, sau đó kiểm phương thức MFA, luật chuyển mail và ứng dụng được cấp quyền mà kẻ tấn công có thể đã thêm."},
	{"logs-password logs-attacker logs-token logs-no-second", "Make a correct password not enough: second factor that cannot be phished (passkey) for everybody, sign-in only from known devices for administrators, short sessions bound to the device.", "Làm cho mật khẩu đúng cũng không đủ: MFA chống lừa đảo (passkey) cho mọi người, quản trị viên chỉ đăng nhập từ thiết bị đã đăng ký, phiên ngắn và gắn với thiết bị."},
	{"logs-records logs-token logs-reset", "Limit what one account can do: records per hour, exports per day, one reset per account. Raise an alarm when an account reads many times more than usual.", "Giới hạn việc một tài khoản làm được: số bản ghi mỗi giờ, số lần xuất mỗi ngày, một lần đặt lại mật khẩu. Báo động khi một tài khoản đọc nhiều gấp nhiều lần ngày thường."},
	{"logs-around", "Close the origin server to everybody but the CDN, on every port, then test from a phone network.", "Đóng máy gốc với mọi nơi trừ CDN, ở mọi cổng, rồi thử lại bằng mạng điện thoại."},
	{"hunt- changed-", "After cleaning, make a list of the clean state (stalecopy baseline) and compare every night. A new hidden file is then found without knowing what it does.", "Sau khi dọn, lập danh sách trạng thái sạch (stalecopy baseline) và so mỗi đêm. File ẩn mới sẽ lộ ra mà không cần biết nó làm gì."},
	{"logs-", "Personal data was possibly read: ask your legal team about the duty to report.", "Có thể dữ liệu cá nhân đã bị đọc: hỏi pháp chế về nghĩa vụ thông báo."},
}

// Plan prints what to do now, in order, for findings of medium or higher.
func Plan(w io.Writer, is []issue.Issue, lang string) {
	rules := map[string]bool{}
	for _, i := range is {
		if i.Severity.Rank() >= issue.Medium.Rank() {
			rules[i.Rule] = true
		}
	}
	n := 0
	for _, s := range steps {
		use := false
		for _, p := range strings.Fields(s.rules) {
			for r := range rules {
				use = use || strings.HasPrefix(r, p)
			}
		}
		if !use {
			continue
		}
		if n == 0 {
			if lang == "vi" {
				fmt.Fprintln(w, "\nVIỆC CẦN LÀM, THEO THỨ TỰ:")
			} else {
				fmt.Fprintln(w, "\nWHAT TO DO NOW, IN THIS ORDER:")
			}
		}
		n++
		t := s.en
		if lang == "vi" {
			t = s.vi
		}
		fmt.Fprintf(w, "%3d. %s\n", n, t)
	}
}
