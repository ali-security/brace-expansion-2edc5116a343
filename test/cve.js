var test = require('tape');
var expand = require('..');
var performance = require('perf_hooks').performance;

function totalLength(expanded) {
  return expanded.reduce(function (sum, s) { return sum + s.length; }, 0);
}

// CVE-2026-14257: `max` caps the number of results but not their length, so
// chaining many brace groups keeps the count under `max` while each result
// grows with the number of groups. Building 100k long results (and the
// intermediate arrays combined along the way) exhausted memory and crashed
// the process with an uncatchable out-of-memory error.
test('total expansion length is bounded', function(t) {
  var str = '{a,b}'.repeat(1500);
  var startTime = performance.now();
  var expanded = expand(str);
  var endTime = performance.now();

  var length = totalLength(expanded);
  t.ok(
    length <= 4000000,
    `Expected total length (${length}) to be bounded`
  );
  t.ok(expanded.length > 0, 'still returns a (truncated) result');
  t.ok(
    expanded.every(function (s) { return /^[ab]+$/.test(s); }),
    'results are valid expansions'
  );
  t.ok(
    endTime - startTime < 5000,
    `Expected time (${endTime - startTime}ms) to be less than 5000ms`
  );

  // The bound is a single accumulator, not a per-level limit, so it holds no
  // matter how many brace groups are chained - not `groups * maxLength`.
  var groupCounts = [100, 1500, 5000];
  for (var i = 0; i < groupCounts.length; i++) {
    var groups = groupCounts[i];
    var total = totalLength(expand('{a,b}'.repeat(groups)));
    t.ok(
      total <= 4000000,
      `Expected total length (${total}) to stay bounded at ${groups} groups`
    );
  }

  t.end();
});

// Expanding the tail iteratively (rather than recursing once per brace group)
// keeps native stack depth constant, so deeply chained input that used to throw
// `RangeError: Maximum call stack size exceeded` around ~2,700 groups now
// returns a bounded result.
test('deep chaining does not overflow the stack', function(t) {
  var str = '{a,b}'.repeat(50000);
  t.doesNotThrow(function () {
    var expanded = expand(str);
    t.ok(expanded.length > 0, 'still returns a (truncated) result');
    t.ok(
      totalLength(expanded) <= 4000000,
      'output stays bounded'
    );
  });

  t.end();
});

test('maxLength option bounds output size', function (t) {
  var str = '{a,b}'.repeat(1500);
  var expanded = expand(str, { maxLength: 100000 });
  var length = totalLength(expanded);
  t.ok(
    length <= 100000,
    `Expected total length (${length}) to respect maxLength`
  );

  // The `${...}` literal branch combines its body with the expanded tail and
  // must be bounded the same way.
  var dollar = '${x}' + '{a,b}'.repeat(20);
  var expandedDollar = expand(dollar, { maxLength: 100000 });
  var dollarLength = totalLength(expandedDollar);
  t.ok(
    dollarLength <= 100000,
    `Expected total length (${dollarLength}) to respect maxLength`
  );

  t.end();
});

// Zero padding makes every value of a sequence as wide as its widest bound, so
// `max` alone doesn't bound a sequence's size: this 200k character input asks
// for 100k values of 200k characters each (~20GB).
test('zero-padded sequence length is bounded', function (t) {
  var width = 200000;
  var str = '{' + '0'.repeat(width - 1) + '1..100000}';
  var startTime = performance.now();
  var expanded = expand(str);
  var endTime = performance.now();

  var length = totalLength(expanded);
  t.ok(
    length <= 4000000,
    `Expected total length (${length}) to be bounded`
  );
  t.equal(expanded.length, 20, 'truncated at the length limit');
  t.equal(expanded[0], '0'.repeat(width - 1) + '1', 'first value is padded');
  t.equal(expanded[19], '0'.repeat(width - 2) + '20', 'last value is padded');
  t.ok(
    expanded.every(function (s) { return s.length === width; }),
    'every value keeps its padding'
  );
  t.ok(
    endTime - startTime < 5000,
    `Expected time (${endTime - startTime}ms) to be less than 5000ms`
  );

  t.end();
});

// Each member of a comma set is capped at `max` values on its own, so a set
// with many expanding members gathered `max` values per member before they
// were combined: this 24k character input gathered 200M values.
test('comma set with many expanding members is bounded', function (t) {
  var str = '{' + new Array(2000).fill('{1..100000}').join(',') + '}';
  var startTime = performance.now();
  var expanded = expand(str);
  var endTime = performance.now();

  t.equal(expanded.length, 100000, 'default max caps expansion');
  t.equal(expanded[0], '1', 'first result comes from the first member');
  t.equal(expanded[99999], '100000', 'last result comes from the first member');
  t.ok(
    totalLength(expanded) <= 4000000,
    'output stays bounded'
  );
  t.ok(
    endTime - startTime < 5000,
    `Expected time (${endTime - startTime}ms) to be less than 5000ms`
  );

  var limited = expand(str, { maxLength: 1000 });
  var limitedLength = totalLength(limited);
  t.ok(
    limitedLength <= 1000,
    `Expected total length (${limitedLength}) to respect maxLength`
  );

  // Bash drops empty results at the top level, and they don't count against
  // `max`, so stopping early must still fill `max` with kept results.
  t.deepEqual(expand('{,a,b,c,d,e}', { max: 3 }), ['a', 'b', 'c']);
  t.deepEqual(
    expand('{,x}{,a,b,c}', { max: 5 }),
    ['a', 'b', 'c', 'x', 'xa']
  );

  t.end();
});
