# Chương 09 · Xác thực và bảo vệ RPC

**INT1405 · Giữa kỳ** · [Mã nguồn](code/) · [Hướng dẫn](code/README.md) · [Tài liệu thiết kế](Bao_cao_lab_9.pdf)

| Thông tin | Nội dung |
| --- | --- |
| Trường | Học viện Công nghệ Bưu chính Viễn thông - Phân viện Thành phố Hồ Chí Minh |
| Khoa | Công nghệ Thông tin 2 |
| Học phần | INT1405 Hệ thống Phân tán |
| Sinh viên | Lê Tiến Hưng |
| Mã sinh viên | N23DCCN023 |
| Email trường | [n23dccn023@student.ptithcm.edu.vn](mailto:n23dccn023@student.ptithcm.edu.vn) |

## Yêu cầu bài tập

Triển khai ba tiến trình gồm máy khách, trung tâm phân phối khóa và máy chủ. Dùng vé, nonce và thử thách để xác thực. Bảo vệ RPC bằng AES-CBC và HMAC-SHA256, kiểm tra tính toàn vẹn trước khi giải mã và xử lý yêu cầu lặp.

## Dữ liệu và kịch bản mẫu

Phiên mẫu ghi số dư 500. Chương trình kiểm tra thêm việc xử lý thông điệp trùng và thông điệp không còn hợp lệ.

## Cài đặt và chạy

Python 3.10 trở lên. Tạo môi trường riêng và cài thư viện trong requirements.txt. Tải hoặc clone kho mã nguồn. Mở PowerShell tại thư mục gốc của repo và chạy các lệnh sau.

```powershell
cd code
python -m venv .venv
.venv/Scripts/python.exe -m pip install -r requirements.txt
.venv/Scripts/python.exe secure_rpc.py
```

## Kết quả thực thi

Máy chủ ghi nhận 500. Cả ba kiểm tra write, replay và tamper trả True. Hai trường hợp sau biểu thị máy chủ đã từ chối yêu cầu sai.

![Kết quả chạy chương 09](minh_chung/ket-qua.png)

[Xem toàn bộ đầu ra của chương trình](minh_chung/ket-qua.txt)

## Đối chiếu tiêu chí và minh chứng

Trong mô phỏng Needham–Schroeder, KDC cấp khóa phiên và vé dành cho Bob. Alice kiểm tra nonce trả về rồi trả lời thử thách của Bob. Dòng RPC trong nhật ký ghi bản mã AES-CBC và thẻ HMAC-SHA256 của yêu cầu mẫu. Khóa phiên không được in. Các dòng CHECK xác nhận từ chối phát lại và dừng trước giải mã khi thẻ sai.

## Kiểm thử tự động

Sau khi cài đặt, chạy trong thư mục `code` của chương. Bộ [kiểm thử](code/test_secure_rpc.py) gồm 2 trường hợp. Kết quả mong đợi là `OK`.

```powershell
.venv/Scripts/python.exe -m unittest -v
```
