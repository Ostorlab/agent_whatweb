# Behavioral checks for current and legacy MapServer CGI fingerprints.
# Usage: ruby plugin_mapserver_check.rb <plugins directory>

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
  def matches(value = nil)
    @matches = value unless value.nil?
    @matches || []
  end
  def passive(&block)
    @passive = block if block
    @passive
  end
  def method_missing(*_args); end
end
plugins_directory = ARGV.fetch(0)
load File.join(plugins_directory, 'mapserver.rb')
plugin = Plugin.plugins.fetch(0)
def observations(plugin, body)
  matches = plugin.matches.filter_map do |match|
    if match[:text] && body.include?(match[:text])
      match
    elsif match[:regexp] && match[:regexp].match?(body)
      match
    elsif match[:version] && (version = body.match(match[:version]))
      match.merge(version: version.captures)
    end
  end
  if plugin.passive
    plugin.instance_variable_set(:@body, body)
    matches.concat(plugin.instance_eval(&plugin.passive))
  end
  matches
end
cases = {
  'modern error title' => ['<TITLE>MapServer Message</TITLE>', true],
  'mixed-case spaced title' => ["<title>\n MapServer Message \n</title>", true],
  'msCGILoadMap error' => ['msCGILoadMap(): Web application error. CGI variable "map" is not set.', true],
  'loadParams error' => ['loadParams(): Web application error. QUERY_STRING is set, but empty.', true],
  'legacy regular expression error' => ["<BODY BGCOLOR=\"#FFFFFF\">\nmsLoadMap(): Regular expression error", true],
  'legacy empty query' => ["No query information to decode. QUERY_STRING is set, but empty.\n", true],
  'other CGI error' => ['<title>Application error</title><p>CGI variable map is not set.</p>', false],
  'prose mention' => ['<title>GIS docs</title><p>MapServer open-source engine</p>', false],
}
failures = cases.filter_map do |name, (body, expected)|
  actual = !observations(plugin, body).empty?
  "#{name}: expected #{expected}, got #{actual}" if actual != expected
end
version_body = '<HEAD><TITLE>MapServer Message</TITLE></HEAD><!-- MapServer version 8.4.0 OUTPUT=PNG -->'
versions = observations(plugin, version_body).flat_map { |match| Array(match[:version]) }
failures << "legacy release comment: expected 8.4.0, got #{versions.inspect}" unless versions.include?('8.4.0')
abort failures.join("\n") unless failures.empty?
puts "mapserver: #{cases.size + 1} cases passed"


# Exercise the same upstream runtime and plugin installation as the Dockerfile in CI.
# Legacy URL-scoped/version predicates are covered by the DSL cases above.
# The engine fixtures below exercise current markers and the legacy passive block.
runtime_cases = cases.reject { |name, _| name == 'legacy regular expression error' }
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
  FileUtils.cp(File.join(plugins_directory, "mapserver.rb"),
               File.join(whatweb_root, "plugins"))

  server = TCPServer.new("127.0.0.1", 0)
  fixtures = runtime_cases.values.map(&:first)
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
    Dir.mktmpdir("mapserver-whatweb") do |directory|
      output = File.join(directory, "results.json")
      urls = runtime_cases.keys.each_index.map { |index| "http://127.0.0.1:#{server.addr[1]}/#{index}" }
      stdout, stderr, status = Open3.capture3(
        "ruby", ENV.fetch("WHATWEB_BINARY"), "--plugins=MapServer", "--color=never",
        "--aggression=1", "--log-json=#{output}", *urls
      )
      abort stdout + stderr unless status.success?
      results = JSON.parse(File.read(output))
      abort "WhatWeb did not return every fixture" unless results.length == runtime_cases.length
      runtime_cases.each_with_index do |(name, (_, expected_product)), index|
        result = results.find { |entry| entry.fetch("target") == urls[index] }
        actual = result && result.fetch("plugins").key?("MapServer")
        abort "real WhatWeb: #{name}: expected #{expected_product}, got #{actual}" unless actual == expected_product
      end
      puts "real WhatWeb: all #{runtime_cases.length} MapServer cases passed"
    end
  ensure
    worker.kill
    worker.join
    server.close
  end
end
