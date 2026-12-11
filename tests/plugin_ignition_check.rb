# Behavioral check for the Ignition Gateway plugin's landing markers.
#
# Usage: ruby plugin_ignition_check.rb <plugins directory>
# Exits 1 if a genuine Ignition landing does not match, or a lookalike does.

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
    raise NoMethodError, "unknown WhatWeb Plugin DSL attribute: #{name}"
  end

  def respond_to_missing?(name, _include_private = false)
    ALLOWED.include?(name)
  end
end

# The public Inductive Automation demo landing carries this import map. The
# Cirrus Link MQTT Engine module is installed there, so the map lists its
# gateway import as well.
REAL_LANDING = <<~HTML
  <!DOCTYPE html>
  <html lang="en">
  <head>
    <meta charset="UTF-8">
    <title>public-demo-fe-0</title>
    <script type="systemjs-importmap">
      {"imports":{"react-dom":"/res/sys/js/react-dom.js","@inductiveautomation/ignition-web-ui":"/res/sys/js/IgnitionWebUi.js","com.cirruslink.mqtt.engine.gateway":"/res/mqtt-engine/engineModule.js","@inductiveautomation/ignition-gateway-app":"/res/sys/js/gateway/ia-gateway.js"}}
    </script>
  </head>
  <body><div id="portal"></div></body>
  </html>
HTML

NO_MODULE_LANDING = REAL_LANDING.sub(
  ',"com.cirruslink.mqtt.engine.gateway":"/res/mqtt-engine/engineModule.js"', ''
)

PROSE_ONLY = <<~HTML
  <!DOCTYPE html><html><head><title>Industrial dashboard</title></head>
  <body>This page mentions Ignition and a gateway in prose only.</body></html>
HTML

ASSET_ONLY = <<~HTML
  <!DOCTYPE html><html><head><title>Other</title>
  <script src="/res/sys/js/IgnitionWebUi.js"></script></head><body></body></html>
HTML

IMPORT_ONLY = <<~HTML
  <!DOCTYPE html><html><head><title>Other</title>
  <script type="systemjs-importmap">{"imports":{"@inductiveautomation/ignition-web-ui":"/x.js"}}</script>
  </head><body></body></html>
HTML

MODULE_PROSE = <<~HTML
  <!DOCTYPE html><html><head><title>Notes</title></head>
  <body>The com.cirruslink.mqtt package is mentioned here in prose only.</body></html>
HTML

MODULE_KEY_WITHOUT_ASSET = <<~HTML
  <!DOCTYPE html><html><head><title>Other</title>
  <script type="systemjs-importmap">{"imports":{"com.cirruslink.mqtt.engine.gateway":"/res/other/engine.js"}}</script>
  </head><body></body></html>
HTML

OTHER_PRODUCT = <<~HTML
  <!DOCTYPE html><html><head><title>Other</title>
  <script type="systemjs-importmap">{"imports":{"@some/other-web-ui":"/res/OtherWebUi.js"}}</script>
  </head><body></body></html>
HTML

plugins_directory = ARGV[0] or abort "usage: ruby plugin_ignition_check.rb <plugins directory>"
load File.join(plugins_directory, "ignition.rb")

plugin = Plugin.plugins.fetch(0)
product_match = plugin.matches.find { |match| match[:name] == "Ignition web UI import map" }
module_match = plugin.matches.find { |match| match[:name] == "Cirrus Link MQTT module import" }
abort "expected the Ignition web UI import-map match" if product_match.nil?
abort "expected the Cirrus Link MQTT module match" if module_match.nil?

product_regexp = Regexp.new(product_match[:regexp])
module_regexp = Regexp.new(module_match[:regexp])

cases = {
  "real demo landing" => [REAL_LANDING, true, true],
  "landing without the module import" => [NO_MODULE_LANDING, true, false],
  "prose-only lookalike" => [PROSE_ONLY, false, false],
  "asset without the import map" => [ASSET_ONLY, false, false],
  "import map without the asset" => [IMPORT_ONLY, false, false],
  "other product import map" => [OTHER_PRODUCT, false, false],
  "module name in prose only" => [MODULE_PROSE, false, false],
  "module key without the engine asset" => [MODULE_KEY_WITHOUT_ASSET, false, false],
}

failures = cases.filter_map do |name, (body, expected_product, expected_module)|
  product = !body.scan(product_regexp).empty?
  module_present = !body.scan(module_regexp).empty?
  next if product == expected_product && module_present == expected_module

  "#{name}: expected product=#{expected_product} module=#{expected_module}, " \
    "got product=#{product} module=#{module_present}"
end

if failures.empty?
  puts "plugin_ignition_check: all #{cases.length} cases passed"
else
  warn failures.join("\n")
  exit 1
end

# Exercise the same upstream runtime and plugin installation as the Dockerfile in CI.
if ENV.key?("WHATWEB_BINARY")
  require "fileutils"
  require "json"
  require "open3"
  require "socket"
  require "tmpdir"

  # The Dockerfile copies the plugins into WhatWeb at image build. The host
  # pytest workflow installs a WhatWeb checkout without this new plugin, so
  # install it next to the configured binary before the runtime check.
  whatweb_root = File.dirname(ENV.fetch("WHATWEB_BINARY"))
  FileUtils.cp(File.join(plugins_directory, "ignition.rb"),
               File.join(whatweb_root, "plugins"))

  server = TCPServer.new("127.0.0.1", 0)
  fixtures = cases.values.map(&:first)
  worker = Thread.new do
    loop do
      socket = server.accept
      begin
        request = socket.gets
        next if request.nil?
        path = request.split.fetch(1)
        while (line = socket.gets) && line != "\r\n"
          # Consume the request headers before writing the response.
        end
        body = fixtures.fetch(path.delete_prefix("/").to_i)
        socket.write("HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n" \
                     "Content-Length: #{body.bytesize}\r\nConnection: close\r\n\r\n#{body}")
      ensure
        socket.close
      end
    end
  end

  begin
    Dir.mktmpdir("ignition-whatweb") do |directory|
      output = File.join(directory, "results.json")
      urls = cases.keys.each_index.map { |index| "http://127.0.0.1:#{server.addr[1]}/#{index}" }
      stdout, stderr, status = Open3.capture3(
        "ruby", ENV.fetch("WHATWEB_BINARY"), "--plugins=Ignition Gateway", "--color=never",
        "--aggression=1", "--log-json=#{output}", *urls
      )
      abort stdout + stderr unless status.success?
      results = JSON.parse(File.read(output))
      abort "WhatWeb did not return every fixture" unless results.length == cases.length
      cases.each_with_index do |(name, (_, expected_product, _)), index|
        result = results.find { |entry| entry.fetch("target") == urls[index] }
        actual = result && result.fetch("plugins").key?("Ignition Gateway")
        abort "real WhatWeb: #{name}: expected #{expected_product}, got #{actual}" unless actual == expected_product
      end
      puts "real WhatWeb: all #{cases.length} Ignition cases passed"
    end
  ensure
    worker.kill
    worker.join
    server.close
  end
end
