// Fixture: safe look-alikes. No line in this file may produce a finding.
class Negative {
  void run(String name, java.sql.Connection conn, JsonReader reader) throws Exception {
    new ProcessBuilder("ls", name).start(); // safe: BF-CODE-JAVA-CMD-INJECTION
    Runtime.getRuntime().exec(new String[] {"ls", name}); // safe: BF-CODE-JAVA-CMD-INJECTION
    var ps = conn.prepareStatement("SELECT * FROM users WHERE name = ?"); // safe: BF-CODE-JAVA-SQL-INJECTION
    ps.setString(1, name);
    ps.executeQuery(); // safe: BF-CODE-JAVA-SQL-INJECTION
    Object o = reader.readObject(); // safe: BF-CODE-JAVA-DESERIALIZATION
    String s = "conn.executeQuery(\"x\" + name)"; // safe: BF-CODE-JAVA-SQL-INJECTION
  }
}
