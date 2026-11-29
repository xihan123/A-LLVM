int eligibility_fixed_array(int seed) {
  int values[4];
  values[0] = seed + 3;
  values[1] = seed * 2 - 1;
  values[2] = values[0] ^ values[1];
  values[3] = values[2] + seed;
  return values[0] + 2 * values[1] + 3 * values[2] + 5 * values[3];
}

int eligibility_ordinary(int *cells, int delta) {
  int first = cells[0];
  cells[1] = first + delta;
  cells[2] = cells[1] ^ 0x1357;
  return cells[0] + 3 * cells[1] - cells[2];
}
