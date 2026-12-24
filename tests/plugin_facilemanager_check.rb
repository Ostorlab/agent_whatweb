# Behavioral check for the facileManager plugin's product markers.
#
# Usage: ruby plugin_facilemanager_check.rb <plugins directory>
# Exits 1 if a genuine facileManager login document does not match, or a
# lookalike that merely names the product matches.
#
# The positive pages are reconstructed from the upstream v6.0.10
# printHeader()/printLoginForm()/displayPreAppForm() templates: the product name
# in the title, the module favicon, the module CSS/JS `?ver=` release and the
# login form. They are not plugin-derived mutations.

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

  %i[
    aggressive authors description dorks matches name passive version website
  ].each do |attribute|
    define_method(attribute) do |value = nil|
      instance_variable_set("@#{attribute}", value) unless value.nil?
      instance_variable_get("@#{attribute}")
    end

    define_method("#{attribute}=") do |value|
      instance_variable_set("@#{attribute}", value)
    end
  end
end

def login_page(title:, version: "6.0.10")
  <<~HTML
    <!DOCTYPE html>
    <html xmlns="http://www.w3.org/1999/xhtml" class="default-theme">
    <head>
    <meta http-equiv="Content-Type" content="text/html; charset=utf-8" />
    <title>#{title} &lsaquo; facileManager</title>
    <link rel="shortcut icon" href="/fm-modules/facileManager/images/favicon.png" />
    <link rel="stylesheet" href="/fm-modules/facileManager/css/login.css?ver=#{version}" type="text/css" />
    <link rel="stylesheet" href="/fm-modules/facileManager/css/themes.css?ver=#{version}" type="text/css" />
    <script src="/fm-modules/facileManager/js/facileManager.php?ver=#{version}" type="text/javascript" charset="utf-8"></script>
    </head>
    <body>
    <h1 class="center"><img alt="facileManager" src="/fm-includes/images/logo.png" /></h1>
    <form id="loginform" class="flex" action="/" method="post">
    <input type="text" name="username" id="username" />
    <input type="password" name="password" id="password" />
    </form>
    <p>© 2013 - 2026 facileManager</p>
    </body></html>
  HTML
end

POSITIVE = {
  "login v6.0.10" => [login_page(title: "Login"), "6.0.10"],
  "login v6.0.11" => [login_page(title: "Login", version: "6.0.11"), "6.0.11"],
  "password reset" => [login_page(title: "Password Reset"), "6.0.10"],
  "error page" => [login_page(title: "Forbidden"), "6.0.10"],
  "subpath mount" => [
    login_page(title: "Login").gsub('href="/fm-modules', 'href="/fm/fm-modules'),
    "6.0.10",
  ],
}

NEGATIVE = {
  "title only" => <<~HTML,
    <html><head><title>Login &lsaquo; facileManager</title></head>
    <body>facileManager</body></html>
  HTML
  "asset without product title" => <<~HTML,
    <html><head><title>Some other login</title>
    <link rel="stylesheet" href="/fm-modules/facileManager/css/login.css?ver=6.0.10" />
    </head><body></body></html>
  HTML
  "marketing page" => <<~HTML,
    <html><head><title>facileManager — easy system administration</title></head>
    <body><a href="/docs">Documentation</a></body></html>
  HTML
  "other module asset" => <<~HTML,
    <html><head><title>Login &lsaquo; facileManager</title>
    <link rel="stylesheet" href="/fm-modules/fmDNS/css/module.css?ver=7.4.7" />
    </head><body></body></html>
  HTML
  "prose mention" => <<~HTML,
    <html><head><title>Dashboard</title></head>
    <body>This host is managed with facileManager.</body></html>
  HTML
}

plugins_directory = ARGV[0]
load File.join(plugins_directory, "facilemanager.rb")

if Plugin.plugins.empty?
  warn "FAIL: facilemanager.rb did not register a plugin"
  exit 1
end

plugin = Plugin.plugins.first
unless plugin.name == "facileManager"
  warn "FAIL: plugin name expected \"facileManager\", got #{plugin.name.inspect}"
  exit 1
end

matches = plugin.matches || []
unless matches.any? { |match| match.is_a?(Hash) && match[:search] == "body" }
  warn "FAIL: plugin defines no :search => body match entry"
  exit 1
end

regexps = matches.filter_map do |match|
  next unless match.is_a?(Hash)
  next unless match[:search].nil? || match[:search] == "body"
  next unless match.key?(:regexp) && !match[:regexp].nil?

  match[:regexp]
end
if regexps.empty?
  warn "FAIL: plugin has no nil/body :regexp match entry"
  exit 1
end

version_patterns = matches.filter_map do |match|
  next unless match.is_a?(Hash) && match.key?(:version)

  match[:version]
end
if version_patterns.empty?
  warn "FAIL: plugin has no :version match entry"
  exit 1
end

def matched?(patterns, page)
  patterns.any? { |pattern| page.match?(pattern) }
end

POSITIVE.each do |name, (page, version)|
  unless matched?(regexps, page)
    warn "FAIL: positive #{name.inspect} did not match"
    exit 1
  end
  found = version_patterns.filter_map { |pattern| page.match(pattern)&.[](1) }
  unless found.include?(version)
    warn "FAIL: positive #{name.inspect} version #{version.inspect} not in #{found.inspect}"
    exit 1
  end
end

NEGATIVE.each do |name, page|
  if matched?(regexps, page)
    warn "FAIL: negative #{name.inspect} matched"
    exit 1
  end
end

puts "facileManager plugin: #{POSITIVE.length} positives and #{NEGATIVE.length} negatives passed"

if ENV.key?("WHATWEB_BINARY")
  require_relative "whatweb_runtime_check"
  cases = POSITIVE.transform_values { |page, version| [page, true, version, 200] }
  NEGATIVE.each { |name, page| cases[name] = [page, false, nil, 200] }
  check_whatweb_runtime("facileManager", "facilemanager.rb", cases, plugins_directory)
end
