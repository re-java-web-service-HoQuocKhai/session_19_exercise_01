# Phân tích logic: Vấn đề Access Token hết hạn sớm

Dưới đây là phân tích chi tiết về lỗi logic trong lớp `TokenService` ban đầu dẫn đến việc người dùng bị đăng xuất liên tục.

---

## 1. Nguyên nhân gốc rễ (Root Cause Analysis)

Trong đoạn code ban đầu:
```java
private final long ACCESS_TOKEN_EXPIRATION_MS = TimeUnit.SECONDS.toMillis(30); // 30 giây
```

Dòng code này sử dụng `TimeUnit.SECONDS.toMillis(30)` để chuyển đổi **30 giây** sang đơn vị mili giây (tương đương `30,000` ms). 

### So sánh với yêu cầu nghiệp vụ:
- **Yêu cầu nghiệp vụ:** Access Token phải có thời hạn là **15 phút**.
  - Quy đổi ra giây: $15 \times 60 = 900$ giây.
  - Quy đổi ra mili giây: $900 \times 1000 = 900,000$ mili giây.
- **Cấu hình hiện tại:** Chỉ có thời hạn **30 giây** (`30,000` ms).

### Hậu quả:
Chính vì thời gian sống của token quá ngắn (chỉ 30 giây), ngay khi người dùng đăng nhập thành công và thực hiện một vài thao tác cơ bản (như cập nhật giỏ hàng hoặc xem đơn hàng), token đã hết hiệu lực. Khi ứng dụng frontend gửi yêu cầu đính kèm token này tới backend, hệ thống sẽ xác thực thất bại (token đã hết hạn) và phản hồi lỗi `401 Unauthorized` hoặc tương tự. Kết quả là ứng dụng buộc người dùng phải đăng nhập lại để nhận token mới, gây gián đoạn và phiền toái lớn.

---

## 2. Vấn đề bảo mật & Phiên bản thư viện (Bonus Security & Versioning Analysis)

Ngoài lỗi cấu hình thời gian hết hạn, đoạn code cũ còn gặp các vấn đề khác khi nâng cấp lên các hệ thống hiện đại hơn (như Java 21 và thư viện JJWT phiên bản mới `0.12.x` / `0.13.0`):

1. **Độ dài khóa bí mật (Secret Key Length):**
   - Khóa `"superSecretKey"` trong code cũ chỉ có độ dài **14 bytes (112 bits)**.
   - Thư viện JJWT từ phiên bản `0.10.0` trở lên yêu cầu khóa bí mật dùng cho thuật toán mã hóa `HS256` phải có độ dài tối thiểu là **256 bits (32 bytes)** để tránh các cuộc tấn công Brute-Force. Nếu sử dụng khóa cũ, hệ thống sẽ ném ra lỗi `WeakKeyException` và không khởi chạy được.
2. **Cú pháp thư viện đã bị loại bỏ (Deprecated & Removed Methods):**
   - Thư viện JJWT `0.12.x+` đã loại bỏ các phương thức cũ như `.setSubject()`, `.setExpiration()`, `.signWith(SignatureAlgorithm, String)`, và `Jwts.parser().setSigningKey(String)`.
   - Cần chuyển đổi sang các phương thức mới: `.subject()`, `.expiration()`, `.signWith(SecretKey)`, và `Jwts.parser().verifyWith(SecretKey).build().parseSignedClaims()`.

---

## 3. Giải pháp khắc phục (Proposed Fix)

### Thay đổi cấu hình thời gian:
Sử dụng `TimeUnit.MINUTES.toMillis(15)` để thiết lập chính xác thời gian sống là **15 phút** thay vì 30 giây.

```java
// Trước khi sửa:
private final long ACCESS_TOKEN_EXPIRATION_MS = TimeUnit.SECONDS.toMillis(30); // 30 giây

// Sau khi sửa:
private final long ACCESS_TOKEN_EXPIRATION_MS = TimeUnit.MINUTES.toMillis(15); // 15 phút (900,000 ms)
```

### Cập nhật khóa bí mật và mã nguồn tương thích với JJWT 0.13.0:
Xem mã nguồn sửa đổi chi tiết tại [TokenService.java](file:///d:/Java%20Web%20Service/Session%2019/exercise_01/src/main/java/com/re/exercise_01/security/TokenService.java).
