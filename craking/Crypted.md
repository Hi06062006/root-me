challenge `ELF ARM - Crypted`

Tổng quan thử thách

Kiến trúc: `ARM ELF`



Khi mở file gốc, chương trình chỉ hiển thị một hàm `entry` với vòng lặp giải nén và báo lỗi `PROT_EXEC|PROT_WRITE` failed nếu chạy trên các hệ điều hành mới (do vi phạm cơ chế bảo vệ W^X).

Lệnh: `upx -d cryptoarm -o unpacked_bin`
 `==> unpacked_bin`
Phan tich tinh (`ghidra`)

Khi đưa unpacked_bin vào Ghidra, việc phân tích mã Assembly (các hàm FUN_000086a0 và FUN_0000872c) chỉ ra chương trình đang sử dụng thuật toán mã hóa RC4

Key (Khóa giải mã): Chương trình nạp chuỗi `moncodesecret` vào bộ nhớ để làm khóa KSA.

Ciphertext (Dữ liệu bị mã hóa): Một mảng gồm 26 bytes mã hex được copy ra: `56 61 ef 2b 9b 20 bd 6c 54 67 20 ba aa 20 7e 5e b1 48 1a 3c 8a 7a 32 4f 3b 54.`

viet script :

```def solve_real_flag():
# Cấp phát 512 bytes để mô phỏng tràn vùng nhớ Heap (chứa số 0)
S = [0] * 512
r2, r3 = 0, 1
while True: # Khởi tạo S-box
	r1 = (r3 + 1) & 0xff
	S[r2] = r2
	r2, r3 = r3, r1
	if r3 == 1: break
		
		S[256] = S[255] = 0
		key = b"moncodesecret"
		
		# Bước KSA (Trộn mảng hỗn loạn)
		while True:
			i = S[255]
			r3 = (S[i] + key[i % len(key)]) & 0xff
			j = (S[256] + r3) & 0xff
			S[256] = j
			
			S[i], S[j] = S[j], S[i] # Swap
			
			i = (S[255] + 1) & 0xff
			S[255] = i
			if i == 0: break
				
				# Bước PRGA
				S[256] = S[255] = 0
				hex_data = "56 61 ef 2b 9b 20 bd 6c 54 67 20 ba aa 20 7e 5e b1 48 1a 3c 8a 7a 32 4f 3b 54"
				buf = bytearray(256)
				buf[:26] = bytes.fromhex(hex_data.replace(" ", ""))
				
				k = 0
				while k < 26:
					k += 1
					i = (S[255] + 1) & 0xff
					S[255] = i
					
					j = (S[i] + S[256]) & 0xff
					S[256] = j
					
					S[i], S[j] = S[j], S[i] # Swap
					
					# Lấy khóa sinh ra không có % 256 (Tái tạo lỗi OOB)
					K = S[S[i] + S[j]] 
					
					# XOR vào buffer bằng index i thay vì index k
					buf[i] ^= K
					
					print("Flag:", "".join(chr(buf[x]) for x in range(26)))
					
					solve_real_flag()`

`flag : Valid fl@g is ~^NHv<uz2O;T`

