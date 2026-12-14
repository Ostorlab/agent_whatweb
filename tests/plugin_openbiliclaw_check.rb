# Behavioral check for the OpenBiliClaw plugin's landing markers.
#
# Usage: ruby plugin_openbiliclaw_check.rb <plugins directory>
# Exits 1 if a genuine OpenBiliClaw landing does not match or a lookalike matches.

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

plugins_directory = ARGV[0] or abort "usage: ruby plugin_openbiliclaw_check.rb <plugins directory>"
load File.join(plugins_directory, "openbiliclaw.rb")
plugin = Plugin.plugins.last

patterns = plugin.matches
                 .select { |match| match[:search] == "body" && match[:regexp].is_a?(Regexp) }
                 .map { |match| match[:regexp] }

def matched?(patterns, body)
  patterns.any? { |pattern| body.match?(pattern) }
end

# Reduced from the real 0.3.228/0.3.229 desktop, setup and mobile landings.
DESKTOP = <<~HTML
  <!doctype html>
  <html lang="zh-CN"><head><title>OpenBiliClaw 推荐首页</title></head>
  <body><a class="brand" href="#home"><span class="brand-title">OpenBiliClaw</span></a></body></html>
HTML
SETUP = <<~HTML
  <!doctype html>
  <html lang="zh-CN"><head><title>OpenBiliClaw · 首次设置</title></head>
  <body><script>globalThis.OpenBiliClawSourceStatus = {};</script></body></html>
HTML
MOBILE = <<~HTML
  <!DOCTYPE html>
  <html lang="zh-CN"><head><title>OpenBiliClaw</title>
  <link rel="manifest" href="manifest.json"></head><body></body></html>
HTML
TITLE_ONLY = '<!doctype html><title>OpenBiliClaw</title><p>A page that mentions OpenBiliClaw.</p>'
PROSE = '<!doctype html><title>Downloads</title><p>Built with OpenBiliClaw-style tooling.</p>'
OTHER = '<!doctype html><title>BiliClaw</title><span class="brand-title">BiliClaw</span>'

cases = {
  'desktop landing' => [DESKTOP, true],
  'setup landing' => [SETUP, true],
  'mobile landing' => [MOBILE, true],
  'title-only page' => [TITLE_ONLY, false],
  'prose mention' => [PROSE, false],
  'other product' => [OTHER, false],
}

failures = cases.filter_map do |name, (body, expected)|
  actual = matched?(patterns, body)
  "#{name}: expected #{expected}, got #{actual}" if actual != expected
end

if failures.empty?
  puts "OpenBiliClaw plugin markers: #{cases.length} cases passed"
  exit 0
end

warn failures.join("\n")
exit 1
