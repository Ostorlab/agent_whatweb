# Behavioral check for the JeecgBoot plugin's product markers.
#
# Usage: ruby plugin_jeecg_check.rb <plugins directory>
# Exits 1 if a genuine JeecgBoot landing does not match, or a lookalike does.

class Plugin
  @plugins = []
  ALLOWED = %i[name authors version description website dorks matches passive aggressive].freeze

  class << self
    attr_reader :plugins

    def define(&block)
      plugin = new
      plugin.instance_eval(&block)
      @plugins << plugin
    end
  end

  ALLOWED.each do |attribute|
    define_method(attribute) do |value = nil|
      instance_variable_set("@#{attribute}", value) unless value.nil?
      instance_variable_get("@#{attribute}")
    end
  end

  def matches(value = nil)
    @matches = value unless value.nil?
    @matches || []
  end

  def method_missing(name, *_args, &_block)
    raise NoMethodError, "unknown WhatWeb Plugin DSL attribute: #{name}" unless ALLOWED.include?(name)

    nil
  end

  def respond_to_missing?(name, _include_private = false)
    ALLOWED.include?(name)
  end
end

# The shipped jeecgboot-vue3/index.html of v3.9.5 with the build placeholder
# `title` replaced by the default `VITE_GLOB_APP_TITLE` and `basePublicPath`
# by the origin root, as the Vite build emits it.
JEECG_395 = <<~HTML
  <!DOCTYPE html>
  <html lang="zh_CN" id="htmlRoot">
    <head>
      <meta charset="UTF-8" />
      <meta http-equiv="X-UA-Compatible" content="IE=edge,chrome=1" />
      <meta name="renderer" content="webkit" />
      <meta name="viewport" content="width=device-width,initial-scale=1.0,minimum-scale=1.0,maximum-scale=1.0,user-scalable=0" />
      <title>JeecgBoot 企业级低代码平台</title>
      <link rel="icon" href="/logo.png" />
      <script>
        window._CONFIG = {};
      </script>
      <script type="module" crossorigin src="/assets/index-3f7f6b2f.js"></script>
      <link rel="stylesheet" href="/assets/index-3f7f6b2f.css">
    </head>
    <body>
      <div id="app">
        <div class="app-loading">
          <div class="app-loading-wrap">
            <img src="/resource/img/logo.png" class="app-loading-logo" alt="Logo" />
            <div class="app-loading-dots">
              <span class="dot dot-spin"><i></i><i></i><i></i><i></i></span>
            </div>
            <div class="app-loading-title">JeecgBoot 企业级低代码平台</div>
          </div>
        </div>
      </div>
    </body>
  </html>
HTML

# The v3.9.6 fixed release ships the same landing template; the inventory is
# not about vulnerability, so both releases must be fingerprinted.
JEECG_396 = JEECG_395.gsub("index-3f7f6b2f", "index-a1b2c3d4")

# A production build is often minified onto one line; the markers survive.
JEECG_MINIFIED = <<~HTML
  <!DOCTYPE html><html lang="zh_CN" id="htmlRoot"><head><meta charset="UTF-8"><title>JeecgBoot 企业级低代码平台</title><link rel="icon" href="/logo.png"></head><body><div id="app"><div class="app-loading"><div class="app-loading-title">JeecgBoot 企业级低代码平台</div></div></div><script type="module" crossorigin src="/assets/index-3f7f6b2f.js"></script></body></html>
HTML

# A generic Vben Admin console has the same shell classes but another product.
VBEN_GENERIC = JEECG_395.gsub("JeecgBoot 企业级低代码平台", "Acme Admin 管理平台")

# A page that names the product in its title but has no application shell.
BLOG = <<~HTML
  <!DOCTYPE html><html><head><title>JeecgBoot 企业级低代码平台 review</title></head>
  <body><h1>Reviewing JeecgBoot</h1><p>This article compares low-code platforms.</p></body></html>
HTML

# The product shell with another title and a passing mention of JeecgBoot.
MENTION = JEECG_395.sub("<title>JeecgBoot 企业级低代码平台</title>", "<title>Another Low-Code Platform</title>")
                      .sub('<div id="app">', '<div id="app"><p>Inspired by JeecgBoot</p>')
                      .sub('<div class="app-loading-title">JeecgBoot 企业级低代码平台</div>',
                           '<div class="app-loading-title">Another Low-Code Platform</div>')

# A lookalike product with a similar name inside the app shell.
OTHER_PRODUCT = JEECG_395.gsub("JeecgBoot 企业级低代码平台", "JeecgFlow 低代码平台")

# A customised JeecgBoot deployment whose title no longer names the product:
# a documented limitation, not a positive.
CUSTOMISED_TITLE = JEECG_395.gsub("JeecgBoot 企业级低代码平台", "Acme Admin")

plugins_directory = ARGV[0] or abort "usage: ruby plugin_jeecg_check.rb <plugins directory>"
load File.join(plugins_directory, "jeecg.rb")

plugin = Plugin.plugins.fetch(0)
matches = plugin.matches.select { |match| match[:search] == "body" }
abort "expected a JeecgBoot body match" if matches.empty?

regexps = matches.map { |match| Regexp.new(match[:regexp]) }
abort "expected no version matcher" unless matches.all? { |match| match[:version].nil? }

cases = {
  "3.9.5 default console landing" => [JEECG_395, true],
  "3.9.6 fixed console landing" => [JEECG_396, true],
  "minified production landing" => [JEECG_MINIFIED, true],
  "generic Vben Admin console" => [VBEN_GENERIC, false],
  "page that only names JeecgBoot in its title" => [BLOG, false],
  "app shell with a passing JeecgBoot mention" => [MENTION, false],
  "JeecgFlow lookalike" => [OTHER_PRODUCT, false],
  "customised title that no longer names the product" => [CUSTOMISED_TITLE, false],
}

failures = cases.filter_map do |name, (body, expected)|
  actual = regexps.any? { |regexp| body.match?(regexp) }
  "#{name}: expected #{expected}, got #{actual}" if actual != expected
end

if failures.empty?
  puts "plugin_jeecg_check: all #{cases.length} cases passed"
else
  warn failures.join("\n")
  exit 1
end
