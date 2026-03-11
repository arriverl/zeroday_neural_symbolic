/*
 * 示例：简单缓冲区溢出（用于神经-符号对齐与 PoC 生成测试）
 * 漏洞点：input 长度未检查即拷贝到 buf，若 len(input) > size 则溢出。
 */
#define BUFFER_SIZE 64

extern char *gets(char *);  /* 仅示例；实际应避免 gets */

void read_input(char *buf, int size) {
    char input[BUFFER_SIZE];
    gets(input);
    /* 无边界检查：若 strlen(input) >= size 则 buf 溢出 */
    for (int i = 0; i < size; i++) {
        buf[i] = input[i];
        if (input[i] == '\0') break;
    }
}

int main(void) {
    char buf[32];
    read_input(buf, 32);
    return 0;
}
