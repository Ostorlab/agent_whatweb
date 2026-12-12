# Run passive product fixtures through an installed WhatWeb runtime.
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
      cases.each_with_index do |(name, (_, expected_product)), index|
        result = results.find { |entry| entry.fetch("target") == urls[index] }
        actual = result && result.fetch("plugins").key?(plugin_name)
        abort "real WhatWeb: #{name}: expected #{expected_product}, got #{actual}" unless actual == expected_product
      end
      puts "real WhatWeb: all #{cases.length} #{plugin_name} cases passed"
    end
  ensure
    worker.kill
    worker.join
    server.close
  end
end
