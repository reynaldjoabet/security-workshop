package workshop

object Hello extends Greeting {
  def main(args: Array[String]) = println(greeting)
}

trait Greeting {
  lazy val greeting: String = "hello"
}

opaque type UserId <: String = String

object UserId {
  inline def apply(value: String): UserId = value
}
