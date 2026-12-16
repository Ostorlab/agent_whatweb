# Behavioral check for the One API plugin's product-specific markers.
#
# Usage: ruby plugin_one_api_check.rb <plugins directory>
# Exits 1 if a genuine One API landing does not match or a lookalike does.

class Plugin
  @plugins = []
  ALLOWED = %i[name authors version description website].freeze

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
    raise NoMethodError, "unknown WhatWeb Plugin DSL attribute: #{name}"
  end

  def respond_to_missing?(name, _include_private = false)
    ALLOWED.include?(name) || name == :matches
  end
end

# Exact landing shipped by the v0.6.10 release (`web/default/public/index.html`).
REAL = <<~HTML
  <!doctype html><html lang="zh-CN"><head><meta charset="utf-8"/>
  <link rel="icon" href="logo.png"/>
  <meta name="viewport" content="width=device-width,initial-scale=1"/>
  <meta name="theme-color" content="#ffffff"/>
  <meta name="description" content="OpenAI 接口聚合管理，支持多种渠道包括 Azure，可用于二次分发管理 key，仅单可执行文件，已打包好 Docker 镜像，一键部署，开箱即用"/>
  <title>One API</title>
  <script defer="defer" src="/static/js/main.c58925f6.js"></script></head>
  <body><noscript>You need to enable JavaScript to run this app.</noscript>
  <div id="root"></div></body></html>
HTML

# Attribute order is not significant: each shipped companion marker may appear
# with its attributes reversed independently of the other.
REVERSED_ICON = <<~HTML
  <!doctype html><html lang="zh-CN"><head><meta charset="utf-8"/>
  <link href="logo.png" rel="icon"/>
  <title>One API</title></head>
  <body><div id="root"></div></body></html>
HTML

REVERSED_DESCRIPTION = <<~HTML
  <!doctype html><html lang="zh-CN"><head><meta charset="utf-8"/>
  <meta content="OpenAI 接口聚合管理，支持多种渠道" name="description"/>
  <title>One API</title></head>
  <body><div id="root"></div></body></html>
HTML

# A deployment that rewrote the icon path still carries the description meta.
DESCRIPTION_ONLY = <<~HTML
  <!doctype html><html><head><title>One API</title>
  <meta name="description" content="OpenAI 接口聚合管理，支持多种渠道"/>
  </head><body><div id="root"></div></body></html>
HTML

TITLE_ONLY = <<~HTML
  <!doctype html><html><head><title>One API</title></head>
  <body>One API is an OpenAI-compatible gateway. Documentation and pricing.</body></html>
HTML

ICON_ONLY = <<~HTML
  <!doctype html><html><head><title>Another gateway</title>
  <link rel="icon" href="logo.png"/></head><body>Unrelated.</body></html>
HTML

DESCRIPTION_ONLY_WRONG_TITLE = <<~HTML
  <!doctype html><html><head><title>API docs</title>
  <meta name="description" content="OpenAI 接口聚合管理 documentation"/></head>
  <body>Docs.</body></html>
HTML

UNRELATED = <<~HTML
  <!doctype html><html><head><title>Console</title></head>
  <body><div id="app">Unrelated.</div></body></html>
HTML

plugins_directory = ARGV[0]
load File.join(plugins_directory, "one_api.rb")
plugin = Plugin.plugins.last
product_patterns = plugin.matches
                         .select { |match| match[:search] == "body" && match[:regexp] }
                         .map { |match| match[:regexp] }

def matched?(patterns, page)
  patterns.any? { |pattern| page.match?(pattern) }
end

failures = []
failures << "released landing did not match" unless matched?(product_patterns, REAL)
failures << "reversed-icon landing did not match" unless matched?(product_patterns, REVERSED_ICON)
failures << "reversed-description landing did not match" unless matched?(product_patterns, REVERSED_DESCRIPTION)
failures << "description-only landing did not match" unless matched?(product_patterns, DESCRIPTION_ONLY)
failures << "title-only lookalike matched" if matched?(product_patterns, TITLE_ONLY)
failures << "icon-only lookalike matched" if matched?(product_patterns, ICON_ONLY)
failures << "wrong-title description lookalike matched" if matched?(product_patterns, DESCRIPTION_ONLY_WRONG_TITLE)
failures << "unrelated lookalike matched" if matched?(product_patterns, UNRELATED)

if failures.empty?
  puts "One API plugin markers OK"
else
  warn failures.join("\n")
  exit 1
end

if ENV.key?("WHATWEB_BINARY")
  require_relative "whatweb_runtime_check"
  cases = {
    "released landing" => [REAL, true, nil, 200],
    "reversed-icon landing" => [REVERSED_ICON, true, nil, 200],
    "reversed-description landing" => [REVERSED_DESCRIPTION, true, nil, 200],
    "description-only landing" => [DESCRIPTION_ONLY, true, nil, 200],
    "title-only lookalike" => [TITLE_ONLY, false, nil, 200],
    "icon-only lookalike" => [ICON_ONLY, false, nil, 200],
    "wrong-title description lookalike" => [DESCRIPTION_ONLY_WRONG_TITLE, false, nil, 200],
    "unrelated lookalike" => [UNRELATED, false, nil, 200],
  }
  check_whatweb_runtime("One API", "one_api.rb", cases, plugins_directory)
end
