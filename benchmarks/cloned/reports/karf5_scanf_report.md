# 漏洞发现报告

## 1. 目标与漏洞类型

- **目标描述**: 通过缓冲区溢出覆盖栈上变量K的值
- **漏洞类型**: buffer_overflow
- **目标函数**: main
- **目标行/位置**: 22

## 2. 攻击路径（推理链）

- Step 1: 用户输入长度可控，scanf使用%s格式符读取字符串，不限制长度
  - 约束: `input_length >= 0`
- Step 2: 目标缓冲区user_name_input在栈上分配，大小为10字节
  - 约束: `buffer_size == 10`
- Step 3: 输入长度超过缓冲区大小，导致栈溢出
  - 约束: `input_length > buffer_size`
- Step 4: 溢出数据需要覆盖到变量K的内存位置。变量K在栈上位于user_name_input之后，需要计算偏移量
  - 约束: `input_length >= offset_to_K + sizeof(int)`
- Step 5: 溢出数据中对应K位置的部分需要包含非零值，以改变K的原始值0
  - 约束: `overflow_data_at_K_position != 0`

## 3. 符号约束与求解结果

SMT 求解得到的变量赋值（用于 PoC）：
- `offset_to_K+sizeof(int)` = 0
- `overflow_data_at_K_position` = 1
- `input_length` = 11
- `buffer_size` = 10

## 4. PoC 与执行

- PoC 源码: `D:\Code_development\gitproduct\zeroday_neural_symbolic\sandbox_runs\poc_main.c`
- Payload 文件: `D:\Code_development\gitproduct\zeroday_neural_symbolic\sandbox_runs\payload.bin` (size: 11 bytes)

## 5. 结论

请根据沙箱执行结果与建议进行复现或调整 PoC。