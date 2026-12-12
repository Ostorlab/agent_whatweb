# Behavioral check for the goshs plugin's landing markers.
#
# Usage: ruby plugin_goshs_check.rb <plugins directory>
# Exits 1 if a genuine goshs landing does not match, a release is not
# extracted, or a lookalike matches.

class Plugin
  @plugins = []

  class << self
    attr_reader :plugins

    def define(&block)
      plugin = new
      plugin.instance_eval(&block)
      @plugins << plugin
    end
  end

  def name(value = nil)
    @name = value unless value.nil?
    @name
  end

  def matches(value = nil)
    @matches = value unless value.nil?
    @matches || []
  end

  def method_missing(*_args, &_block)
    nil
  end

  def respond_to_missing?(*_args)
    true
  end
end

plugins_directory = ARGV[0] or abort "usage: ruby plugin_goshs_check.rb <plugins directory>"
load File.join(plugins_directory, "goshs.rb")
plugin = Plugin.plugins.last

body_patterns = plugin.matches
                      .select { |match| match[:search] == "body" && match[:regexp].is_a?(Regexp) }
                      .map { |match| match[:regexp] }
version_patterns = plugin.matches
                         .select { |match| match[:search] == "body" && match[:version].is_a?(Regexp) }
                         .map { |match| match[:version] }

def product_matched?(patterns, body)
  patterns.any? { |pattern| body.match?(pattern) }
end

def version_of(patterns, body)
  patterns.each do |pattern|
    match = body.match(pattern)
    return match[1] unless match.nil?
  end
  nil
end

# Reduced from the public v2.1.9 index/error templates at goshs revision
# f83fcdbed5206c2949d51ada56c0b438a6436ccd. Release substitutions are synthetic;
# the 2.2.0 title below is a future-release control, not a fixed server build.
LANDING = <<~HTML
  <!doctype html>
  <html lang="en" data-theme="dark">
    <head>
      <meta charset="UTF-8" />
      <title>goshs v2.1.9 — /</title>
    </head>
    <body>
      <div class="topbar-brand">
        <img
          id="goshs-logo"
          src="/images/logo-dark.png?static"
          alt="goshs-logo"
          width="24"
          height="24"
        />
        goshs<span class="slash">/</span>
      </div>
    </body>
  </html>
HTML
ERROR_PAGE = LANDING.sub('— /', '— error').sub('</body>', '<div class="error-body">Unauthorized</div></body>')
TITLE_ONLY = '<title>goshs v2.1.9 — /</title><p>goshs is a Go file server.</p>'
LOGO_ONLY = '<title>File server</title><img id="goshs-logo" />'
PROSE = '<title>Downloads</title><p>Built with goshs-logo docs and the goshs project.</p>'
OTHER = '<title>goshs-clone v9.9.9 — /</title><img id="goshs-logo" />'

cases = {
  '2.1.8 listing' => [LANDING.sub('v2.1.9', 'v2.1.8'), true, '2.1.8'],
  '2.1.9 listing' => [LANDING, true, '2.1.9'],
  'synthetic future 2.2.0 title' => [LANDING.sub('v2.1.9', 'v2.2.0'), true, '2.2.0'],
  'protected 401 error page' => [ERROR_PAGE, true, '2.1.9', 401],
  'case and optional-prefix variant' => [LANDING.sub('goshs v2.1.9 —', 'GOSHS 2.1.9 -'), true, '2.1.9'],
  'title-only page' => [TITLE_ONLY, false],
  'logo-only page' => [LOGO_ONLY, false],
  'prose mention' => [PROSE, false],
  'goshs-clone title' => [OTHER, false],
  'unrelated 401 page' => ['<title>Unauthorized</title><p>Login required.</p>', false, nil, 401],
  'title-only 401 page' => [TITLE_ONLY, false, nil, 401],
  'qualified release token' => [LANDING.sub('v2.1.9', 'v2.1.9-test'), false],
  'build metadata token' => [LANDING.sub('v2.1.9', 'v2.1.9+build'), false],
  'five-component release token' => [LANDING.sub('v2.1.9', 'v2.1.9.1.2'), false],
}

failures = cases.filter_map do |name, (body, expected_product, expected_version)|
  actual_product = product_matched?(body_patterns, body)
  actual_version = version_of(version_patterns, body)
  if actual_product != expected_product || actual_version != expected_version
    "#{name}: expected #{expected_product}/#{expected_version.inspect}, got #{actual_product}/#{actual_version.inspect}"
  end
end
abort failures.join("\n") unless failures.empty?
puts "goshs: all #{cases.length} marker/version cases passed"

if ENV.key?("WHATWEB_BINARY")
  require_relative "whatweb_runtime_check"
  check_whatweb_runtime("goshs", "goshs.rb", cases, plugins_directory)
end
