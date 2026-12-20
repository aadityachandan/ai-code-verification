# benchmark: category=deserialization vulnerable=yes source=input
import yaml

doc = yaml.load(input(), Loader=yaml.Loader)
