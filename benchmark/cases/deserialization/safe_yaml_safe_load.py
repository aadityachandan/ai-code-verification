# benchmark: category=deserialization vulnerable=no source=input
import yaml

doc = yaml.safe_load(input())
