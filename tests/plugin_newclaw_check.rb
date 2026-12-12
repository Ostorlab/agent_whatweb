# Behavioral checks for NewClaw title encodings and lookalikes.
# Usage: ruby plugin_newclaw_check.rb <plugins directory>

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
  def method_missing(*_args); end
end
plugins_directory = ARGV.fetch(0)
load File.join(plugins_directory, 'newclaw.rb')
regex = Plugin.plugins.fetch(0).matches.fetch(0).fetch(:regexp)
cases = {
  'literal dash' => ['<title>NewClaw — Chat</title>', true],
  'named entity' => ['<title>NewClaw &mdash; Chat</title>', true],
  'decimal entity' => ['<title>NewClaw &#8212; Chat</title>', true],
  'hex entity' => ['<title>NewClaw &#x2014; Chat</title>', true],
  'uppercase hex entity' => ['<title>NewClaw &#X2014; Chat</title>', true],
  'multiline document' => ["<!doctype html>\n<title data-app=\"chat\">\n NewClaw —\n Chat \n</title>", true],
  'clone title' => ['<title>NewClaw clone — Chat</title>', false],
  'other dashboard' => ['<title>OtherDashboard — Chat</title>', false],
  'prose mention' => ['<title>Example</title><p>NewClaw — Chat</p>', false],
}
failures = cases.filter_map do |name, (body, expected)|
  actual = !body.scan(regex).empty?
  "#{name}: expected #{expected}, got #{actual}" if actual != expected
end
abort failures.join("\n") unless failures.empty?
puts "newclaw: #{cases.size} cases passed"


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
  FileUtils.cp(File.join(plugins_directory, "newclaw.rb"),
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
    Dir.mktmpdir("newclaw-whatweb") do |directory|
      output = File.join(directory, "results.json")
      urls = cases.keys.each_index.map { |index| "http://127.0.0.1:#{server.addr[1]}/#{index}" }
      stdout, stderr, status = Open3.capture3(
        "ruby", ENV.fetch("WHATWEB_BINARY"), "--plugins=NewClaw", "--color=never",
        "--aggression=1", "--log-json=#{output}", *urls
      )
      abort stdout + stderr unless status.success?
      results = JSON.parse(File.read(output))
      abort "WhatWeb did not return every fixture" unless results.length == cases.length
      cases.each_with_index do |(name, (_, expected_product)), index|
        result = results.find { |entry| entry.fetch("target") == urls[index] }
        actual = result && result.fetch("plugins").key?("NewClaw")
        abort "real WhatWeb: #{name}: expected #{expected_product}, got #{actual}" unless actual == expected_product
      end
      puts "real WhatWeb: all #{cases.length} NewClaw cases passed"
    end
  ensure
    worker.kill
    worker.join
    server.close
  end
end
