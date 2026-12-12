# frozen_string_literal: true

require 'json'
require 'open3'
require 'securerandom'
require 'timeout'

class Sandbox
  Result = Struct.new(:value, :stdout, keyword_init: true)

  class ExecutionError < StandardError
    attr_reader :stderr, :status

    def initialize(message, stderr: '', status: nil)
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
    @container_name = "ruby-sandbox-#{SecureRandom.hex(12)}"
    command = [
      'docker', 'run', '--detach', '--rm', '--name', @container_name,
      '--network', 'none', '--read-only',
      '--mount', "type=bind,source=#{@directory},target=/workspace,readonly",
      '--workdir', '/workspace', '--user', '65534:65534',
      '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges',
      '--memory', '256m', '--pids-limit', '64', '--cpus', '1',
      @image, 'sleep', 'infinity'
    ]
    _stdout, stderr, status = Open3.capture3(*command)
    raise ExecutionError.new('Sandbox startup failed', stderr: stderr, status: status.exitstatus) unless status.success?

    ObjectSpace.define_finalizer(self, self.class.finalizer(@container_name))
  end

  def self.finalizer(container_name)
    proc {
      puts "[Sandbox] finalizer: rm'ing #{container_name}"
      system('docker', 'rm', '-f', container_name, out: File::NULL, err: File::NULL)
    }
  end

  def close
    puts "[Sandbox] close: @closed=#{closed}"
    return if @closed

    puts "[Sandbox] close: rm'ing #{container_name}"
    _stdout, stderr, status = Open3.capture3('docker', 'rm', '-f', @container_name)

    raise ExecutionError.new('Sandbox cleanup failed', stderr: stderr, status: status.exitstatus) unless status.success?

    @closed = true
    ObjectSpace.undefine_finalizer(self)
    puts '[Sandbox] close: complete'
  end

  # Returns a Result containing the JSON-compatible expression value and stdout.
  # Exceptions in the container are reported as ExecutionError, with stderr.
  def eval(code, data: nil)
    raise ExecutionError, 'Sandbox is closed' if @closed
    raise ArgumentError, 'data must be JSON-compatible (hash keys must be strings)' unless json_value?(data)

    request = JSON.generate('code' => code, 'data' => data)
    command = ['docker', 'exec', '-i', @container_name, 'ruby', '-e', RUNNER]

    stdin, output, errors, wait = Open3.popen3(*command)
    writer = Thread.new do
      stdin.write(request)
    rescue Errno::EPIPE, IOError
      # The container may exit before consuming all input.
    ensure
      stdin.close
    end
    stdout_reader = Thread.new { output.read }
    stderr_reader = Thread.new { errors.read }
    begin
      status = Timeout.timeout(@timeout_seconds) { wait.value }
    rescue Timeout::Error
      close
      begin
        Process.kill('KILL', wait.pid)
      rescue StandardError
        nil
      end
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
      raise ExecutionError.new("Sandbox execution failed (exit #{status.exitstatus})", stderr: stderr,
                                                                                       status: status.exitstatus)
    end

    payload = JSON.parse(stdout)
    Result.new(value: payload.fetch('value'), stdout: payload.fetch('stdout'))
  rescue JSON::ParserError, KeyError => e
    raise ExecutionError.new("Invalid sandbox response: #{e.message}", stderr: stderr)
  end

  private

  def json_value?(value, ancestors = [])
    case value
    when NilClass, TrueClass, FalseClass, String, Integer
      true
    when Float
      value.finite?
    when Array, Hash
      return false if ancestors.include?(value.object_id)

      ancestors += [value.object_id]
      if value.is_a?(Array)
        value.all? { |child| json_value?(child, ancestors) }
      else
        value.all? { |key, child| key.is_a?(String) && json_value?(child, ancestors) }
      end
    else
      false
    end
  end

  RUNNER = <<~'RUBY'
    require "json"
    require "stringio"

    request = JSON.parse(STDIN.read)
    data = request.fetch("data")
    output = StringIO.new
    $stdout = output
    value = eval(request.fetch("code"), binding, "(user code)")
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
