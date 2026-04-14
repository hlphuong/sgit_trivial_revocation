#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <openssl/rand.h>
#include "aes_gcm.h"
#include "AE_Nested_AES.h" // Sử dụng IV_LEN, TAG_LEN, KEY_LEN

// --- CẤU TRÚC 1: SGITLINE (Trivial Revocation) ---
// Quy trình: Giải mã từng dòng (k_old) -> Mã hóa lại từng dòng (k_new)
void sgitline_trivial_revocation(uint8_t *ciphertext_old, int total_size, uint8_t *k_old, uint8_t *k_new) {
    uint8_t iv[IV_LEN], tag[TAG_LEN];
    uint8_t plaintext_line[4096];
    uint8_t lct_new[4096];

    // Mô phỏng việc duyệt qua các dòng trong Repo [cite: 532, 680]
    // Trong thực tế, bạn sẽ parse ciphertext dựa trên cấu trúc lưu trữ dòng
    char *ptr = (char*)ciphertext_old;
    char *line = strtok(ptr, "\n"); 

    while (line != NULL) {
        int l_len = strlen(line);

        // 1. Decrypt line j với khóa cũ [cite: 680, 753]
        gcm_decrypt((uint8_t*)line, l_len, tag, k_old, iv, IV_LEN, plaintext_line);

        // 2. Encrypt line j với khóa mới (Revoke) [cite: 534, 744]
        RAND_bytes(iv, IV_LEN);
        gcm_encrypt(plaintext_line, l_len, k_new, iv, IV_LEN, lct_new, tag);

        line = strtok(NULL, "\n");
    }
}

// --- CẤU TRÚC 2: SGITCHAR (Trivial Revocation) ---
// Quy trình: Giải mã toàn bộ file (k_old) -> Mã hóa lại toàn bộ file (k_new)
void sgitchar_trivial_revocation(uint8_t *ciphertext_old, int total_size, uint8_t *k_old, uint8_t *k_new) {
    uint8_t *plaintext = malloc(total_size);
    uint8_t *ciphertext_new = malloc(total_size + 32);
    uint8_t iv[IV_LEN], tag[TAG_LEN];

    // 1. Decrypt toàn bộ khối dữ liệu (k_old) 
    gcm_decrypt(ciphertext_old, total_size, tag, k_old, iv, IV_LEN, plaintext);

    // 2. Encrypt toàn bộ khối dữ liệu với khóa mới (k_new) [cite: 538, 743]
    RAND_bytes(iv, IV_LEN);
    gcm_encrypt(plaintext, total_size, k_new, iv, IV_LEN, ciphertext_new, tag);

    free(plaintext);
    free(ciphertext_new);
}

// Hàm hỗ trợ đọc file test.txt
uint8_t* load_test_file(const char* path, long *size) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    fseek(f, 0, SEEK_END);
    *size = ftell(f);
    fseek(f, 0, SEEK_SET);
    uint8_t *buf = malloc(*size + 1);
    fread(buf, *size, 1, f);
    buf[*size] = '\0';
    fclose(f);
    return buf;
}

int main() {
    long fsize;
    uint8_t *content = load_test_file("test.txt", &fsize);
    if (!content) {
        printf("Lỗi: Không tìm thấy file test.txt\n");
        return 1;
    }

    uint8_t k_old[KEY_LEN], k_new[KEY_LEN];
    RAND_bytes(k_old, KEY_LEN);
    RAND_bytes(k_new, KEY_LEN);

    clock_t start, end;

    // --- TEST SGITLINE REVocation ---
    start = clock();
    sgitline_trivial_revocation(content, fsize, k_old, k_new);
    end = clock();
    printf("Trivial SGitLine (Line-wise) Revoke Time: %f s\n", (double)(end - start) / CLOCKS_PER_SEC);

    // --- TEST SGITCHAR REVocation ---
    // Khôi phục lại buffer vì strtok đã làm hỏng content
    uint8_t *content_char = load_test_file("test.txt", &fsize);
    start = clock();
    sgitchar_trivial_revocation(content_char, fsize, k_old, k_new);
    end = clock();
    printf("Trivial SGitChar (Whole-file) Revoke Time: %f s\n", (double)(end - start) / CLOCKS_PER_SEC);

    free(content);
    free(content_char);
    return 0;
}