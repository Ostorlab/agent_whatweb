# Run passive product fixtures through an installed WhatWeb runtime.
# Cases contain body, expected product, expected version (nil means no version is
# expected), and optional HTTP status / content type (default text/html).
require "fileutils"
require "json"
require "open3"
require "socket"
require "tmpdir"

def check_whatweb_runtime(plugin_name, plugin_file, cases, plugins_directory)
  # Match the Dockerfile's plugin installation in the configured host runtime.
  whatweb_root = File.dirname(ENV.fetch("WHATWEB_BINARY"))
  FileUtils.cp(File.join(plugins_directory, plugin_file),
               File.join(whatweb_root, "plugins"))

  server = TCPServer.new("127.0.0.1", 0)
  fixtures = cases.values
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
        body, _, _, http_status, content_type, extra_headers =
          fixtures.fetch(path.delete_prefix("/").to_i)
        http_status ||= 200
        content_type ||= "text/html; charset=utf-8"
        extra_headers ||= {}
        reason = http_status == 401 ? "Unauthorized" : "OK"
        fixture_headers = extra_headers.map { |name, value| "#{name}: #{value}\r\n" }.join
        socket.write("HTTP/1.1 #{http_status} #{reason}\r\nContent-Type: #{content_type}\r\n" \
                     "#{fixture_headers}Content-Length: #{body.bytesize}\r\n" \
                     "Connection: close\r\n\r\n#{body}")
      ensure
        socket.close
      end
    end
  end

  begin
    Dir.mktmpdir("#{plugin_name.downcase}-whatweb") do |directory|
      output = File.join(directory, "results.json")
      urls = cases.keys.each_index.map { |index| "http://127.0.0.1:#{server.addr[1]}/#{index}" }
      stdout, stderr, status = Open3.capture3(
        "ruby", ENV.fetch("WHATWEB_BINARY"), "--plugins=#{plugin_name}", "--color=never",
        "--aggression=1", "--log-json=#{output}", *urls
      )
      abort stdout + stderr unless status.success?
      results = JSON.parse(File.read(output))
      abort "WhatWeb did not return every fixture" unless results.length == cases.length
      cases.each_with_index do |(name, (_, expected_product, expected_version, expected_status)), index|
        result = results.find { |entry| entry.fetch("target") == urls[index] }
        abort "real WhatWeb: #{name}: missing result" if result.nil?
        expected_status ||= 200
        abort "real WhatWeb: #{name}: wrong HTTP status" unless result.fetch("http_status") == expected_status
        actual = result.fetch("plugins").key?(plugin_name)
        abort "real WhatWeb: #{name}: expected #{expected_product}, got #{actual}" unless actual == expected_product
        plugin_match = result.fetch("plugins")[plugin_name]
        versions = plugin_match.nil? ? [] : plugin_match.fetch("version", [])
        expected_versions = expected_version.nil? ? [] : [expected_version]
        abort "real WhatWeb: #{name}: wrong version #{versions.inspect}" unless versions == expected_versions
      end
      puts "real WhatWeb: all #{cases.length} #{plugin_name} cases passed"
    end
  ensure
    worker.kill
    worker.join
    server.close
  end
end
