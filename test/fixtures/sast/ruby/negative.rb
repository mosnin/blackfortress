# Fixture: safe look-alikes. No line in this file may produce a finding.
class Handler
  def call(params)
    eval("1 + 1") # safe: BF-CODE-RB-EVAL
    obj.instance_eval { reset! } # safe: BF-CODE-RB-EVAL
    system("convert", params[:file], "out.png") # safe: BF-CODE-RB-CMD-INJECTION
    puts "listing #{params[:dir]}" # safe: BF-CODE-RB-CMD-INJECTION
    config = YAML.safe_load(params[:yaml]) # safe: BF-CODE-RB-UNSAFE-LOAD
  end
end
=begin
eval(params[:code]) inside a block comment safe: BF-CODE-RB-EVAL
=end
