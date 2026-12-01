// bench.cpp — KernSight 演示用性能测试程序
// 内置三类典型性能问题，参数固定、每次运行表现一致（无随机漂移）。
// 编译：g++ -O2 -g -o bench bench.cpp

#include <chrono>
#include <cmath>
#include <cstdio>
#include <vector>

static volatile long g_sink = 0;   // 防止编译器把计算整体优化掉

// ① 缓存失效：二维数组按「列优先」遍历（跨行访问，cache line 大量失效）
static void cache_thrash(int n, int rounds) {
    std::vector<int> mat((size_t)n * n);
    for (int r = 0; r < rounds; ++r)
        for (int j = 0; j < n; ++j)        // 外层：列
            for (int i = 0; i < n; ++i)    // 内层：行 → 每步跳 n 个元素
                g_sink += mat[(size_t)i * n + j];
}

// ② 循环内重复计算：每次迭代重算同一个与 i 无关的 sqrt
static void redundant_compute(int n) {
    volatile double acc = 0;
    for (int i = 0; i < n; ++i)
        acc += std::sqrt(1234567.0);       // 应该提到循环外，却反复算
    g_sink += (long)acc;
}

// ③ 分支难预测：xorshift 伪随机数据上的 if
static void unpredictable_branch(int n) {
    std::vector<int> data((size_t)n);
    unsigned seed = 12345;
    for (int i = 0; i < n; ++i) {
        seed ^= seed << 13; seed ^= seed >> 17; seed ^= seed << 5;
        data[i] = (seed & 1) ? 1 : -1;
    }
    volatile long sum = 0;
    for (int i = 0; i < n; ++i) {
        if (data[i] > 0) sum += data[i];
        else sum -= data[i];
    }
    g_sink += sum;
}

int main() {
    const int n = 2048;
    const int rounds = 8;

    auto t0 = std::chrono::steady_clock::now();
    cache_thrash(n, rounds);
    auto t1 = std::chrono::steady_clock::now();
    std::printf("cache_thrash      : %.1f ms\n",
                std::chrono::duration<double, std::milli>(t1 - t0).count());

    t0 = std::chrono::steady_clock::now();
    redundant_compute(20000000);
    t1 = std::chrono::steady_clock::now();
    std::printf("redundant_compute : %.1f ms\n",
                std::chrono::duration<double, std::milli>(t1 - t0).count());

    t0 = std::chrono::steady_clock::now();
    unpredictable_branch(20000000);
    t1 = std::chrono::steady_clock::now();
    std::printf("unpred_branch     : %.1f ms\n",
                std::chrono::duration<double, std::milli>(t1 - t0).count());

    std::printf("sink = %ld\n", (long)g_sink);
    return 0;
}
