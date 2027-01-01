# Fixture: every line marked "expect:" must produce that rule and nothing else.
class Handler
  def call(params)
    eval(params[:code]) # expect: BF-CODE-RB-EVAL
    system("convert #{params[:file]} out.png") # expect: BF-CODE-RB-CMD-INJECTION
    listing = `ls #{params[:dir]}` # expect: BF-CODE-RB-CMD-INJECTION
    config = YAML.load(params[:yaml]) # expect: BF-CODE-RB-UNSAFE-LOAD
    session = Marshal.load(cookies[:blob]) # expect: BF-CODE-RB-UNSAFE-LOAD
  end
end
