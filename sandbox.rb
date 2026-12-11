require "json"
require "open3"
require "securerandom"
require "timeout"

class Sandbox
  Result = Struct.new(:value, :stdout, keyword_init: true)

  class ExecutionError < StandardError
    attr_reader :stderr, :status

    def initialize(message, stderr: "", status: nil)
      super(message)
      @stderr = stderr
      @status = status
    end
  end

  class TimeoutError < ExecutionError; end

  # The directory is captured at construction time. The image must contain Ruby.
  def initialize(directory: Dir.pwd, image: "ruby:#{RUBY_VERSION}-alpine", timeout_seconds: 10)
    @directory = File.realpath(directory)
    @image = image
    @timeout_seconds = timeout_seconds
  end

  # Returns a Result containing the JSON-compatible expression value and stdout.
  # Exceptions in the container are reported as ExecutionError, with stderr.
  def eval(code)
    container_name = "ruby-sandbox-#{SecureRandom.hex(12)}"
    command = [
      "docker", "run", "--rm", "-i", "--name", container_name,
      "--network", "none", "--read-only",
      "--mount", "type=bind,source=#{@directory},target=/workspace,readonly",
      "--workdir", "/workspace", "--user", "65534:65534",
      "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
      "--memory", "256m", "--pids-limit", "64", "--cpus", "1",
      @image, "ruby", "-e", RUNNER
    ]

    stdin, output, errors, wait = Open3.popen3(*command)
    writer = Thread.new do
      begin
        stdin.write(code)
      rescue Errno::EPIPE, IOError
        # The container may exit before consuming all input.
      ensure
        stdin.close
      end
    end
    stdout_reader = Thread.new { output.read }
    stderr_reader = Thread.new { errors.read }
    begin
      status = Timeout.timeout(@timeout_seconds) { wait.value }
    rescue Timeout::Error
      Open3.capture3("docker", "rm", "-f", container_name)
      Process.kill("KILL", wait.pid) rescue nil
      wait.value
      raise TimeoutError, "Sandbox exceeded #{@timeout_seconds} seconds"
    ensure
      writer.join
      stdout = stdout_reader.value
      stderr = stderr_reader.value
      output.close
      errors.close
    end

    unless status.success?
      raise ExecutionError.new("Sandbox execution failed (exit #{status.exitstatus})", stderr: stderr, status: status.exitstatus)
    end

    payload = JSON.parse(stdout)
    Result.new(value: payload.fetch("value"), stdout: payload.fetch("stdout"))
  rescue JSON::ParserError, KeyError => error
    raise ExecutionError.new("Invalid sandbox response: #{error.message}", stderr: stderr)
  end

  RUNNER = <<~'RUBY'.freeze
    require "json"
    require "stringio"

    code = STDIN.read
    output = StringIO.new
    $stdout = output
    value = eval(code, TOPLEVEL_BINDING, "(user code)")
    # JSON.generate otherwise silently turns some Ruby objects into strings.
    valid = ->(item) do
      case item
      when NilClass, TrueClass, FalseClass, String, Integer
        true
      when Float
        item.finite?
      when Array
        item.all? { |child| valid.call(child) }
      when Hash
        item.all? { |key, child| key.is_a?(String) && valid.call(child) }
      else
        false
      end
    end
    raise TypeError, "return value must be JSON-compatible (hash keys must be strings)" unless valid.call(value)
    STDOUT.write(JSON.generate("value" => value, "stdout" => output.string))
  RUBY
end
