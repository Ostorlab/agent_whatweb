# Behavioral check for the TrailSnap boot-splash landing plugin markers.
#
# Usage: ruby plugin_trailsnap_check.rb <plugins directory>
# Exits 1 if a genuine TrailSnap landing does not match, or a lookalike
# matches. When WHATWEB_BINARY is set, the body fixtures are also run through
# the real WhatWeb runtime.
require_relative "whatweb_plugin_stub"

plugins_directory = ARGV[0] or abort "usage: ruby plugin_trailsnap_check.rb <plugins directory>"
load File.join(plugins_directory, "trailsnap.rb")
plugin = Plugin.plugins.last
match = plugin.matches.find { |candidate| candidate[:search] == "body" }

failures = []
failures << "plugin name is not TrailSnap" unless plugin.name == "TrailSnap"
failures << "plugin website is wrong" unless plugin.website == "https://github.com/LC044/TrailSnap"
failures << "plugin has no Ostorlab author" unless Array(plugin.authors).include?("Ostorlab")
failures << "no body match" if match.nil?
regexp = match && match[:regexp]
failures << "no regexp" if regexp.nil?

REAL_LANDING = <<~HTML
  <!doctype html>
  <html lang="zh-CN">
    <head>
      <meta charset="UTF-8" />
      <link rel="icon" type="image/svg+xml" href="/logo.svg" />
      <link rel="manifest" href="/manifest.webmanifest" />
      <title>行影集 ✨</title>
    </head>
    <body>
      <div id="app">
        <div class="boot-splash" role="status" aria-live="polite" aria-label="行影集正在启动">
          <div class="boot-splash__content">
            <div class="boot-splash__logo-wrap">
              <img class="boot-splash__logo" src="/logo.svg" alt="行影集" />
            </div>
            <h1 class="boot-splash__title">行影集</h1>
          </div>
        </div>
      </div>
      <script type="module" src="/src/main.ts"></script>
    </body>
  </html>
HTML

REORDERED_LANDING = REAL_LANDING
  .sub('<link rel="manifest" href="/manifest.webmanifest" />', "")
  .sub('<h1 class="boot-splash__title">行影集</h1>',
       '<h1 class="boot-splash__title">行影集</h1><link rel="manifest" href="/manifest.webmanifest" />')

REORDERED_BOOT_SPLASH = REAL_LANDING
  .sub('<div class="boot-splash" role="status" aria-live="polite" aria-label="行影集正在启动">',
       '<div aria-label="行影集正在启动" role="status" aria-live="polite" class="boot-splash is-ready">')

QUOTED_DOC_LANDING = '<html><head><title>行影集 ✨</title><link rel="manifest" href="/manifest.webmanifest" /></head>' \
  '<body><pre>&lt;div class="boot-splash" aria-label="行影集正在启动"&gt;' \
  '&lt;img class="boot-splash__logo" src="/logo.svg"&gt;</pre></body></html>'

BUILT_LANDING = REAL_LANDING.sub(
  '<script type="module" src="/src/main.ts"></script>',
  '<script type="module" crossorigin src="/assets/index-AbCdEf12.js"></script>' \
  '<link rel="stylesheet" crossorigin href="/assets/index-AbCdEf12.css">'
)

# Each case: name => [expected_product, body].
cases = {
  "real shipped landing" => [true, REAL_LANDING],
  "real shipped landing with reordered markers" => [true, REORDERED_LANDING],
  "boot-splash with aria-label before class and extra class token" => [true, REORDERED_BOOT_SPLASH],
  "built landing with hashed assets" => [true, BUILT_LANDING],
  "title only" => [
    false, "<html><head><title>行影集 ✨</title></head><body></body></html>",
  ],
  "boot-splash without aria label" => [
    false,
    '<html><head><title>行影集 ✨</title><link rel="manifest" href="/manifest.webmanifest" /></head>' \
    '<body><div class="boot-splash"><img class="boot-splash__logo" src="/logo.svg" /></div></body></html>',
  ],
  "aria label without boot-splash class" => [
    false,
    '<html><head><title>行影集 ✨</title><link rel="manifest" href="/manifest.webmanifest" /></head>' \
    '<body><div aria-label="行影集正在启动"><img class="boot-splash__logo" src="/logo.svg" /></div></body></html>',
  ],
  "missing boot logo class" => [
    false,
    '<html><head><title>行影集 ✨</title><link rel="manifest" href="/manifest.webmanifest" /></head>' \
    '<body><div class="boot-splash" aria-label="行影集正在启动">' \
    '<div class="boot-splash__logo-wrap"></div></div></body></html>',
  ],
  "data-prefixed attributes do not satisfy real attributes" => [
    false,
    '<html><head><title>行影集 ✨</title><link rel="manifest" href="/manifest.webmanifest" /></head>' \
    '<body><div data-class="boot-splash" data-aria-label="行影集正在启动">' \
    '<img class="boot-splash__logo" src="/logo.svg" /></div></body></html>',
  ],
  "missing manifest link" => [
    false,
    '<html><head><title>行影集 ✨</title></head>' \
    '<body><div class="boot-splash" aria-label="行影集正在启动"><img class="boot-splash__logo" src="/logo.svg" /></div></body></html>',
  ],
  "other aria label" => [
    false,
    '<html><head><title>行影集 ✨</title><link rel="manifest" href="/manifest.webmanifest" /></head>' \
    '<body><div class="boot-splash" aria-label="另一个应用正在启动"><img class="boot-splash__logo" src="/logo.svg" /></div></body></html>',
  ],
  "splash markup quoted as documentation text" => [false, QUOTED_DOC_LANDING],
  "prose mention only" => [
    false,
    "<html><head><title>相册</title></head><body>行影集 正在启动 boot-splash manifest.webmanifest</body></html>",
  ],
  "another Chinese photo app" => [
    false,
    '<html><head><title>相册 ✨</title><link rel="manifest" href="/manifest.webmanifest" /></head>' \
    '<body><div class="boot-splash" aria-label="相册正在启动"><img class="boot-splash__logo" src="/logo.svg" /></div></body></html>',
  ],
  "generic splash page" => [
    false,
    '<html><head><title>Loading</title></head><body><div class="splash">Loading...</div></body></html>',
  ],
  "title followed by unclosed angle brackets" => [
    false,
    '<html><head><title>行影集 ✨</title></head><body>' + ("<" * 50_000) + "</body></html>",
  ],
}

if regexp
  cases.each do |name, (expected, body)|
    actual = body.match?(regexp)
    failures << "#{name}: expected #{expected}, got #{actual}" if actual != expected
  end
  adversarial_body = cases.fetch("title followed by unclosed angle brackets").last
  started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
  begin
    limited = Regexp.new(regexp.source, regexp.options, timeout: 1.0)
    limited.match?(adversarial_body)
  rescue Regexp::TimeoutError
    failures << "title followed by unclosed angle brackets: regex exceeded 1s"
  end
  elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - started
  failures << "title followed by unclosed angle brackets: took #{elapsed.round(3)}s" if elapsed > 1.0
end

abort failures.join("\n") unless failures.empty?
puts "trailsnap: all #{cases.length} landing marker cases passed"

if ENV.key?("WHATWEB_BINARY")
  require_relative "whatweb_runtime_check"
  runtime_cases = cases.to_h do |name, (expected, body)|
    [name, [body, expected, nil, 200, "text/html; charset=utf-8", {}]]
  end
  check_whatweb_runtime("TrailSnap", "trailsnap.rb", runtime_cases, plugins_directory)
end
