# ProxyIPv6 Manager

Ứng dụng web Flask quản lý 3proxy IPv6 native và Forwarder Tunnel. Giao diện tiếng Việt, tự đồng bộ IPv4/IPv6 khi VPS đổi IP, tự mở port tường lửa nếu máy có `ufw`, `firewalld` hoặc `iptables`, và hỗ trợ chạy Docker trên hầu hết Linux.

## Tính năng chính

- Tự phát hiện `iface`, IPv4 public và prefix IPv6 `/64` khi mở app hoặc khi IP thay đổi.
- Tạo dải proxy IPv6 native bằng 3proxy.
- Xoay toàn bộ IPv6 hoặc xoay từng cổng.
- Forwarder Tunnel cho danh sách proxy dạng `ip:port` hoặc `ip:port:user:pass`.
- Tự mở port TCP sau khi deploy hoặc restart forwarder.
- UI tiếng Việt nền tối, hiệu ứng mượt và thông báo toast tự ẩn.
- Cài/kiểm tra 3proxy qua nút trong giao diện hoặc chạy bằng Docker.

## Chạy nhanh bằng Docker (khuyến nghị)

> Docker cần `network_mode: host` và `privileged: true` để container có quyền gán IPv6 vào card mạng host và mở port.

```bash
docker compose up -d --build
```

Sau đó mở:

```text
http://IP_VPS:88
```

Tài khoản mặc định:

```text
admin / 123
```

Dữ liệu cấu hình được lưu trong thư mục `./data`. Xem log container:

```bash
docker compose logs -f
```

Dừng ứng dụng:

```bash
docker compose down
```

## Cài Python thủ công trên Linux

Bạn có thể dùng script tự nhận diện package manager:

```bash
sudo sh scripts/install_python.sh
```

Hoặc cài thủ công:

### Ubuntu/Debian

```bash
sudo apt-get update -y
sudo apt-get install -y python3 python3-venv python3-pip 3proxy iproute2 iptables curl wget
```

### AlmaLinux/Rocky/CentOS/Fedora

```bash
sudo dnf install -y python3 python3-pip 3proxy iproute iptables curl wget || sudo yum install -y python3 python3-pip 3proxy iproute iptables curl wget
```

### Alpine

```bash
sudo apk add --no-cache python3 py3-pip py3-virtualenv 3proxy iproute2 iptables curl wget
```

## Chạy bằng Python venv

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
sudo python app.py
```

Truy cập `http://IP_VPS:88`.

## Cấu hình IPv6 cần có

- VPS phải được nhà cung cấp cấp IPv6 routed prefix, thường là `/64`.
- Nếu chạy Docker, dùng `network_mode: host` để app nhìn thấy card mạng thật.
- App sẽ tự điền `Card mạng (Iface)`, `Prefix IPv6` và `IP Host hiển thị`; bạn vẫn có thể sửa tay nếu provider có cấu hình đặc biệt.

## Mở tường lửa

Khi deploy native proxy hoặc restart forwarder, app sẽ thử mở port TCP bằng các công cụ đang có trên máy:

- `ufw allow PORT/tcp` hoặc range.
- `firewall-cmd --add-port` + reload.
- `iptables` rule INPUT.

Nếu máy không có các công cụ trên, log sẽ cảnh báo và bạn cần mở port từ firewall của nhà cung cấp VPS/security group.

## Ghi chú bảo mật

- Đổi `ADMIN_USER`, `ADMIN_PASS` và `app.secret_key` trong `app.py` trước khi dùng production.
- Chỉ mở dải port cần dùng.
- Với Docker, quyền `privileged` là cần thiết cho gán IPv6 nhưng làm tăng quyền của container; chỉ chạy trên VPS tin cậy.
