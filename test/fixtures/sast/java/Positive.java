// Fixture: every line marked "expect:" must produce that rule and nothing else.
import java.io.ObjectInputStream;

class Positive {
  void run(String name, java.sql.Connection conn, ObjectInputStream in) throws Exception {
    Runtime.getRuntime().exec("ls " + name); // expect: BF-CODE-JAVA-CMD-INJECTION
    new ProcessBuilder("sh", "-c", "grep " + name + " log"); // expect: BF-CODE-JAVA-CMD-INJECTION
    conn.createStatement().executeQuery("SELECT * FROM users WHERE name = '" + name + "'"); // expect: BF-CODE-JAVA-SQL-INJECTION
    Object o = in.readObject(); // expect: BF-CODE-JAVA-DESERIALIZATION
  }
}
