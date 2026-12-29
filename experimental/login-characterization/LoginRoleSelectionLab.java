import java.sql.Connection;
import java.sql.DriverManager;
import java.util.Arrays;
import java.util.Properties;
import java.util.Set;
import java.util.stream.Collectors;

import com.zaxxer.hikari.HikariDataSource;
import org.compiere.db.CConnection;
import org.compiere.db.DB_PostgreSQL;
import org.compiere.util.DB;
import org.compiere.util.Ini;
import org.compiere.util.KeyNamePair;
import org.compiere.util.Login;
import org.postgresql.ds.PGSimpleDataSource;

/**
 * Runs the target Login.getRoles method with a synthetic database and mocked
 * connection-provider initialization. This is not a full OSGi or login test.
 */
public final class LoginRoleSelectionLab {
    private static final String URL = "jdbc:postgresql://db:5432/guard_lab"
            + "?currentSchema=adempiere&connectTimeout=5&socketTimeout=10";

    public static void main(String[] args) throws Exception {
        try (Connection connection = open(); var statement = connection.createStatement()) {
            statement.execute("CREATE SCHEMA adempiere");
            statement.execute("ALTER ROLE guard_lab SET search_path = adempiere");
            statement.execute("CREATE TABLE adempiere.ad_sysconfig "
                    + "(ad_sysconfig_id int, name text, value text, isactive char(1),"
                    + " ad_client_id int, ad_org_id int)");
            statement.execute("CREATE TABLE adempiere.ad_client (ad_client_id int, isactive char(1))");
            statement.execute("CREATE TABLE adempiere.ad_user "
                    + "(ad_user_id int, ad_client_id int, name text, ldapuser text, email text,"
                    + " password text, isactive char(1))");
            statement.execute("CREATE TABLE adempiere.ad_role "
                    + "(ad_role_id int, name text, isactive char(1), ismasterrole char(1),"
                    + " isaccessallorgs char(1), isuseuserorgaccess char(1))");
            statement.execute("CREATE TABLE adempiere.ad_user_roles "
                    + "(ad_user_id int, ad_role_id int, ad_client_id int, isactive char(1))");
            statement.execute("CREATE TABLE adempiere.ad_role_orgaccess (ad_role_id int, isactive char(1))");
            statement.execute("CREATE TABLE adempiere.ad_user_orgaccess (ad_user_id int, isactive char(1))");
            statement.execute("INSERT INTO adempiere.ad_client VALUES (40,'Y'),(41,'Y')");
            statement.execute("INSERT INTO adempiere.ad_user VALUES "
                    + "(10,40,'shared',NULL,'shared@example.invalid','fixture','Y'),"
                    + "(11,41,'shared',NULL,'shared@example.invalid','fixture','Y')");
            statement.execute("INSERT INTO adempiere.ad_role VALUES "
                    + "(20,'bound role','Y','N','Y','N'),(30,'other role','Y','N','Y','N'),"
                    + "(31,'inactive assignment','Y','N','Y','N')");
            statement.execute("INSERT INTO adempiere.ad_user_roles VALUES "
                    + "(10,20,40,'Y'),(11,30,40,'Y'),(11,31,40,'N')");
        }

        PGSimpleDataSource source = new PGSimpleDataSource();
        source.setURL(URL);
        source.setUser("guard_lab");
        try (HikariDataSource pool = new HikariDataSource()) {
            pool.setDataSource(source);
            pool.setMaximumPoolSize(2);
            pool.setConnectionTimeout(5000);
            DB_PostgreSQL database = new DB_PostgreSQL() {
                @Override
                public String convertStatement(String sql) {
                    return sql;
                }

                @Override
                public Connection getCachedConnection(CConnection ignored, boolean autoCommit, int isolation)
                        throws Exception {
                    Connection connection = pool.getConnection();
                    connection.setTransactionIsolation(isolation);
                    connection.setAutoCommit(autoCommit);
                    return connection;
                }
            };
            CConnection target = new CConnection("db");
            setField(CConnection.class, target, "m_db", database);
            setField(CConnection.class, target, "m_type", database.getName());
            Ini.setClient(false);
            setField(DB.class, null, "s_cc", target);

            Login login = new Login(new Properties());
            assertRoles(login, Set.of(20, 30));
            execute("UPDATE adempiere.ad_user SET isactive='N' WHERE ad_user_id=11");
            assertRoles(login, Set.of(20));
            execute("UPDATE adempiere.ad_user SET isactive='Y' WHERE ad_user_id=11");
            execute("UPDATE adempiere.ad_client SET isactive='N' WHERE ad_client_id=41");
            assertRoles(login, Set.of(20));
            System.out.println("TARGET_LOGIN_ROLE_SELECTION_PASS");
        }
    }

    private static void setField(Class<?> owner, Object instance, String name, Object value) throws Exception {
        var field = owner.getDeclaredField(name);
        field.setAccessible(true);
        field.set(instance, value);
    }

    private static Connection open() throws Exception {
        return DriverManager.getConnection(URL, "guard_lab", "");
    }

    private static void execute(String sql) throws Exception {
        try (Connection connection = open(); var statement = connection.createStatement()) {
            statement.executeUpdate(sql);
        }
    }

    private static void assertRoles(Login login, Set<Integer> expected) {
        KeyNamePair[] roles = login.getRoles("shared", new KeyNamePair(40, "fixture"));
        if (roles == null || roles.length != expected.size()
                || !Arrays.stream(roles).map(KeyNamePair::getKey).collect(Collectors.toSet()).equals(expected)) {
            throw new AssertionError("Unexpected target login role selection");
        }
    }
}
