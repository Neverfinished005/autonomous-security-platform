// An ES module (.mjs): RED's CommonJS test loads it with require() or import().
export function reportQuery(day) {
  if (!day) {
    return "SELECT * FROM reports";
  }
  return "SELECT * FROM reports WHERE day = '" + day + "'"; // FINDING
}
