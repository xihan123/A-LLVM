#include <assert.h>
#include <stdio.h>

int eligibility_fixed_array(int seed);
int eligibility_ordinary(int *cells, int delta);

static int fixed_array_oracle(int seed) {
  int first = seed + 3;
  int second = seed * 2 - 1;
  int third = first ^ second;
  int fourth = third + seed;
  return first + 2 * second + 3 * third + 5 * fourth;
}

static int ordinary_memory_oracle(int *cells, int delta) {
  int expected_middle = cells[0] + delta;
  int expected_last = expected_middle ^ 0x1357;
  int expected_result = cells[0] + 3 * expected_middle - expected_last;
  cells[1] = expected_middle;
  cells[2] = expected_last;
  return expected_result;
}

int main(void) {
  for (int seed = -31; seed <= 31; ++seed)
    assert(eligibility_fixed_array(seed) == fixed_array_oracle(seed));

  for (int seed = -19; seed <= 19; ++seed) {
    int actual[4] = {seed * 11, 0x2468, -0x1357, 0x55aa};
    int expected[4] = {actual[0], actual[1], actual[2], actual[3]};
    int delta = seed * 7 - 3;
    int want = ordinary_memory_oracle(expected, delta);
    int got = eligibility_ordinary(actual, delta);
    assert(got == want);
    for (unsigned i = 0; i < 4; ++i)
      assert(actual[i] == expected[i]);
  }

  puts("VMP eligibility supported forms OK");
  return 0;
}
