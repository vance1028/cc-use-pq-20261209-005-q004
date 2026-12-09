#include <stddef.h>
#include <stdint.h>

#ifndef FIXTURE_VARIANT
#define FIXTURE_VARIANT 1
#endif

typedef void (*TraceFn)(char operation, unsigned id, uintptr_t pc);

static int calibrate(int reading, TraceFn trace, unsigned id) {
    trace('E', id, (uintptr_t)&calibrate);
    const int centered = reading - 100;
    const int result = centered * FIXTURE_VARIANT + 100;
    trace('X', id, 0);
    return result;
}

int collect_mean(const int *readings, size_t length, TraceFn trace, unsigned id) {
    trace('E', id, (uintptr_t)&collect_mean);
    int sum = 0;
    for (size_t i = 0; i < length; i++) {
        sum += calibrate(readings[i], trace, id + (unsigned)i + 1);
    }
    trace('X', id, 0);
    return sum / (int)length;
}
