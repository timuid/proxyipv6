# Tor HTTP Centralized Matrix

Ứng dụng Flask quản lý **một process Tor duy nhất** và sinh nhiều cổng `HTTPTunnelPort` trong `/etc/tor/torrc`. Giao diện tiếng Việt hỗ trợ tạo dồn port, kiểm tra exit IP IPv4/IPv6, xem log Tor, chỉnh sửa `torrc` trực tiếp và xuất danh sách proxy HTTP đang LIVE.

## Tính năng chính

- Quản lý tập trung một file `/etc/tor/torrc`, giảm số process và RAM so với chạy nhiều instance.
- Tạo hàng loạt HTTP tunnel port từ một cổng bắt đầu.
- Lưu trạng thái port vào `tor_matrix_state.json` và tự khôi phục sau khi restart app.
- Kiểm tra proxy qua `127.0.0.1:PORT`, nhận diện IPv4/IPv6, quốc gia, ping và tốc độ cơ bản.
- Chỉnh sửa raw `torrc` trên giao diện web kèm CSRF protection.
- Docker/Compose host network để port Tor mở trực tiếp trên VPS.

## Chạy bằng Docker

```bash
docker compose up -d --build
```

Mở giao diện:

```text
http://IP_VPS:5050
```

Mật khẩu mặc định:

```text
123
```

Nên đổi mật khẩu bằng biến môi trường `ADMIN_PASSWORD` trong `docker-compose.yml` trước khi dùng thật.

## Cài Python thủ công

Có thể dùng script tự nhận diện distro:

```bash
sudo sh scripts/install_python.sh
```

Cài Tor và dependency hệ thống:

### Ubuntu/Debian

```bash
sudo apt-get update -y
sudo apt-get install -y tor python3 python3-venv python3-pip iproute2 curl
```

### RHEL/Fedora/Rocky/Alma

```bash
sudo dnf install -y tor python3 python3-pip iproute curl || sudo yum install -y tor python3 python3-pip iproute curl
```

### Alpine

```bash
sudo apk add --no-cache tor python3 py3-pip py3-virtualenv iproute2 curl
```

## Chạy bằng venv

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
sudo APP_PORT=5050 ADMIN_PASSWORD='mat-khau-moi' python app.py
```

## Biến môi trường

| Biến | Mặc định | Ý nghĩa |
| --- | --- | --- |
| `APP_HOST` | `0.0.0.0` | IP bind Flask |
| `APP_PORT` | `5050` | Port giao diện web |
| `ADMIN_PASSWORD` | `123` | Mật khẩu đăng nhập |
| `MAX_INSTANCES` | `1000` | Số port tối đa cho một lần setup |
| `SINGLE_TORRC_PATH` | `/etc/tor/torrc` | File cấu hình Tor |
| `SINGLE_TOR_DATA` | `/var/lib/tor` | DataDirectory Tor |
| `STATE_FILE` | `tor_matrix_state.json` | File lưu trạng thái port |
| `FLASK_SECRET_KEY` | random | Secret key Flask/CSRF |

## Lưu ý vận hành

- App cần quyền ghi `/etc/tor/torrc` và reload/restart service Tor.
- Nếu chạy Docker, nên dùng `network_mode: host` để các cổng `HTTPTunnelPort` nghe trực tiếp trên host.
- Firewall/security group của VPS cần mở `APP_PORT` và dải port proxy bạn tạo.
- Endpoint export chỉ xuất proxy dạng `127.0.0.1:PORT` vì Tor HTTP tunnel nghe local/host theo cấu hình hiện tại.
